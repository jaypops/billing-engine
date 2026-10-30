use uuid::Uuid;

use super::model::{SaveOutcome, SavedAuthorization};
use crate::crypto::{self, Key};
use crate::error::AppError;
use crate::paystack::types::StorableAuthorization;

use sqlx::PgConnection;

// ---------------------------------------------------------------------------
// 1. Associated-data helper
// ---------------------------------------------------------------------------

/// The bytes bound as associated data for an attempt's encrypted payload.
///
/// This is the **single source of truth**: the encrypting side (`save`) and
/// the decrypting side (the scheduler) both call this. If they ever disagreed,
/// every decrypt would fail.
pub(crate) fn associated_data(attempt_id: Uuid) -> Vec<u8> {
    attempt_id.as_bytes().to_vec()
}

// ---------------------------------------------------------------------------
// 2. Card-field cleaner (pure, no database)
// ---------------------------------------------------------------------------

/// Cleaned card display fields, safe to insert against the DB CHECKs.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct CleanedCardFields {
    pub last_four: Option<String>,
    pub exp_month: Option<i16>,
    pub exp_year: Option<i16>,
}

/// Drop card display values that would violate the database CHECKs.
///
/// Invalid values become `None` (and are logged by attempt id) so that bad
/// *display* data can never fail a save. Brand passes through unchanged and is
/// not handled here.
pub(crate) fn clean_card_fields(
    attempt_id: Uuid,
    last_four: Option<String>,
    exp_month: Option<String>,
    exp_year: Option<String>,
) -> CleanedCardFields {
    // last_four is deliberately *not* trimmed: " 424" must not sneak through.
    let last_four = match last_four {
        Some(v) if v.len() == 4 && v.bytes().all(|b| b.is_ascii_digit()) => Some(v),
        Some(_) => {
            tracing::warn!(attempt_id = %attempt_id, "dropping invalid last_four");
            None
        }
        None => None,
    };

    let exp_month = match exp_month {
        Some(v) => match v.trim().parse::<i16>() {
            Ok(n) if (1..=12).contains(&n) => Some(n),
            _ => {
                tracing::warn!(attempt_id = %attempt_id, "dropping invalid exp_month");
                None
            }
        },
        None => None,
    };

    let exp_year = match exp_year {
        Some(v) => match v.trim().parse::<i16>() {
            Ok(n) if (2000..=2099).contains(&n) => Some(n),
            _ => {
                tracing::warn!(attempt_id = %attempt_id, "dropping invalid exp_year");
                None
            }
        },
        None => None,
    };

    CleanedCardFields {
        last_four,
        exp_month,
        exp_year,
    }
}

pub(crate) async fn fetch_by_attempt_id(
    conn: &mut PgConnection,
    attempt_id: Uuid,
) -> Result<Option<SavedAuthorization>, AppError> {
    let saved = sqlx::query_as!(
        SavedAuthorization,
        r#"
        SELECT
            id,
            customer_id,
            payment_attempt_id,
            ciphertext,
            nonce,
            key_version,
            card_last_four,
            card_brand,
            card_expiry_month,
            card_expiry_year,
            created_at
        FROM saved_authorizations
        WHERE payment_attempt_id = $1
        "#,
        attempt_id
    )
    .fetch_optional(&mut *conn)
    .await?;

    Ok(saved)
}

// ---------------------------------------------------------------------------
// 4. save_authorization
// ---------------------------------------------------------------------------

/// Persist the authorization for an attempt.
///
/// **Internal write. Does not check ownership and does not open or commit a
/// transaction** — the caller (settle) owns the transaction, and this runs only
/// after the attempt has been authorized. Same warning as
/// `transition_attempt_status`.
///
/// The card code is encrypted here and never logged. Card display fields are
/// cleaned so bad display data can never fail the save.
pub(crate) async fn save_authorization(
    conn: &mut PgConnection,
    attempt_id: Uuid,
    storable: &StorableAuthorization,
    key: &Key,
) -> Result<SaveOutcome, AppError> {
    // 1. Encrypt the code. Never log or include the plaintext.
    let aad = associated_data(attempt_id);
    let encrypted = crypto::encrypt(key, &storable.code, &aad)
        .map_err(|_| AppError::Internal("failed to encrypt authorization".into()))?;

    // 2. Clean card display fields.
    let card = clean_card_fields(
        attempt_id,
        storable.last4.clone(),
        storable.exp_month.clone(),
        storable.exp_year.clone(),
    );

    // 3. Single INSERT ... SELECT. customer_id is derived in SQL, never passed.
    //    created_at is left to its column default.
    let row_id = Uuid::now_v7();

    let result = sqlx::query!(
        r#"
        INSERT INTO saved_authorizations (
            id,
            customer_id,
            payment_attempt_id,
            ciphertext,
            nonce,
            key_version,
            card_last_four,
            card_brand,
            card_expiry_month,
            card_expiry_year
        )
        SELECT
            $1,
            c.id,
            pa.id,
            $3::bytea,
            $4::bytea,
            $5,
            $6::text,
            $7::text,
            $8::smallint,
            $9::smallint
        FROM payment_attempts pa
        JOIN subscriptions s ON s.id = pa.subscription_id
        JOIN customers c ON c.id = s.customer_id
        WHERE pa.id = $2
        ON CONFLICT (payment_attempt_id) DO NOTHING
        "#,
        row_id,
        attempt_id,
        &encrypted.ciphertext[..],
        &encrypted.nonce[..],
        encrypted.key_version,
        card.last_four,
        storable.brand.as_deref(),
        card.exp_month,
        card.exp_year,
    )
    .execute(&mut *conn)
    .await?;

    // 4. One row affected means we saved it.
    if result.rows_affected() == 1 {
        return Ok(SaveOutcome::Saved);
    }

    // 5. Zero rows: either already existed, or the attempt doesn't exist.
    let exists = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM saved_authorizations WHERE payment_attempt_id = $1) AS "exists!""#,
        attempt_id
    )
    .fetch_one(&mut *conn)
    .await?;

    if exists {
        Ok(SaveOutcome::AlreadySaved)
    } else {
        Err(AppError::NotFound(format!(
            "payment attempt {attempt_id} not found"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{make_attempt, seed_pending_subscription};

    // --- 1. associated_data -------------------------------------------------

    #[test]
    fn associated_data_is_deterministic_and_id_specific() {
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        assert_eq!(associated_data(a), associated_data(a));
        assert_ne!(associated_data(a), associated_data(b));
    }

    // --- 2. clean_card_fields ----------------------------------------------

    fn clean(
        last_four: Option<&str>,
        month: Option<&str>,
        year: Option<&str>,
    ) -> CleanedCardFields {
        clean_card_fields(
            Uuid::nil(),
            last_four.map(str::to_owned),
            month.map(str::to_owned),
            year.map(str::to_owned),
        )
    }

    #[test]
    fn valid_values_pass() {
        let c = clean(Some("4242"), Some("12"), Some("2099"));
        assert_eq!(c.last_four.as_deref(), Some("4242"));
        assert_eq!(c.exp_month, Some(12));
        assert_eq!(c.exp_year, Some(2099));
    }

    #[test]
    fn wrong_length_last_four_dropped() {
        assert_eq!(clean(Some("424"), None, None).last_four, None);
        assert_eq!(clean(Some("42424"), None, None).last_four, None);
    }

    #[test]
    fn non_digit_last_four_dropped() {
        assert_eq!(clean(Some("42a2"), None, None).last_four, None);
        assert_eq!(clean(Some("    "), None, None).last_four, None);
    }

    #[test]
    fn leading_zeros_preserved_in_last_four() {
        // Stored as text; an accidental numeric conversion would drop the zeros.
        assert_eq!(
            clean(Some("0042"), None, None).last_four.as_deref(),
            Some("0042")
        );
    }

    #[test]
    fn month_bounds() {
        assert_eq!(clean(None, Some("0"), None).exp_month, None);
        assert_eq!(clean(None, Some("13"), None).exp_month, None);
        assert_eq!(clean(None, Some("1"), None).exp_month, Some(1));
        assert_eq!(clean(None, Some("12"), None).exp_month, Some(12));
    }

    #[test]
    fn year_bounds() {
        assert_eq!(clean(None, None, Some("1999")).exp_year, None);
        assert_eq!(clean(None, None, Some("2100")).exp_year, None);
        assert_eq!(clean(None, None, Some("2000")).exp_year, Some(2000));
        assert_eq!(clean(None, None, Some("2099")).exp_year, Some(2099));
    }

    #[test]
    fn month_and_year_are_trimmed() {
        // Documents leniency: whitespace around month/year is trimmed.
        // (Paystack sends plain "12"/"2030", so this is just a guard.)
        assert_eq!(clean(None, Some(" 5 "), None).exp_month, Some(5));
        assert_eq!(clean(None, None, Some(" 2030 ")).exp_year, Some(2030));
    }

    #[test]
    fn non_numeric_text_dropped() {
        let c = clean(Some("abcd"), Some("may"), Some("soon"));
        assert_eq!(c.last_four, None);
        assert_eq!(c.exp_month, None);
        assert_eq!(c.exp_year, None);
    }

    #[test]
    fn one_bad_field_does_not_affect_others() {
        let c = clean(Some("4242"), Some("13"), Some("2030"));
        assert_eq!(c.last_four.as_deref(), Some("4242"));
        assert_eq!(c.exp_month, None);
        assert_eq!(c.exp_year, Some(2030));
    }

    #[test]
    fn all_none_stays_none() {
        assert_eq!(clean(None, None, None), CleanedCardFields::default());
    }

    // --- 3/4. save_authorization + fetch_by_attempt_id ---------------------

    fn test_key() -> Key {
        Key::new(&[0x42; 32]).unwrap()
    }

    #[sqlx::test]
    async fn save_then_fetch_decrypts_to_original_code(pool: sqlx::PgPool) {
        let mut conn = pool.acquire().await.unwrap();

        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let attempt = make_attempt(&mut conn, subscription_id).await;

        let key = test_key();
        let storable = StorableAuthorization {
            code: "AUTH_test_code_123".to_string(),
            last4: Some("4242".to_string()),
            exp_month: Some("12".to_string()),
            exp_year: Some("2030".to_string()),
            brand: Some("visa".to_string()),
        };

        let outcome = save_authorization(&mut conn, attempt.id, &storable, &key)
            .await
            .expect("save should succeed");
        assert_eq!(outcome, SaveOutcome::Saved);

        let saved = fetch_by_attempt_id(&mut conn, attempt.id)
            .await
            .expect("fetch should succeed")
            .expect("row should exist");

        // Ciphertext is not the plaintext.
        assert_ne!(saved.ciphertext, storable.code.as_bytes());

        // Decrypting with the attempt's AAD returns the original code.
        let aad = associated_data(attempt.id);
        let encrypted = saved
            .to_encrypted_value()
            .expect("row should convert to EncryptedValue");
        let plaintext = crypto::decrypt(&key, &encrypted, &aad).expect("decrypt should succeed");
        assert_eq!(plaintext, storable.code);

        // The cleaner's output actually reached the database.
        assert_eq!(saved.card_last_four.as_deref(), Some("4242"));
        assert_eq!(saved.card_expiry_month, Some(12));
        assert_eq!(saved.card_expiry_year, Some(2030));

        // customer_id came from the subscription's customer, not a caller.
        let expected_customer: Uuid = sqlx::query_scalar!(
            r#"
            SELECT c.id
            FROM subscriptions s
            JOIN customers c ON c.id = s.customer_id
            WHERE s.id = $1
            "#,
            subscription_id
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        assert_eq!(saved.customer_id, expected_customer);
    }

    #[sqlx::test]
    async fn second_save_is_already_saved(pool: sqlx::PgPool) {
        let mut conn = pool.acquire().await.unwrap();

        let (subscription_id, _) = seed_pending_subscription(&pool).await;
        let attempt = make_attempt(&mut conn, subscription_id).await;

        let key = test_key();
        let storable = StorableAuthorization {
            code: "AUTH_once".to_string(),
            last4: Some("4242".to_string()),
            exp_month: Some("12".to_string()),
            exp_year: Some("2030".to_string()),
            brand: Some("visa".to_string()),
        };

        let first = save_authorization(&mut conn, attempt.id, &storable, &key)
            .await
            .expect("first save should succeed");
        assert_eq!(first, SaveOutcome::Saved);

        let before = fetch_by_attempt_id(&mut conn, attempt.id)
            .await
            .unwrap()
            .expect("row should exist after first save");

        // Second save, same attempt.
        let second = save_authorization(&mut conn, attempt.id, &storable, &key)
            .await
            .expect("second save should not error");
        assert_eq!(second, SaveOutcome::AlreadySaved);

        // Still exactly one row.
        let count: i64 = sqlx::query_scalar!(
            r#"SELECT COUNT(*) AS "count!" FROM saved_authorizations WHERE payment_attempt_id = $1"#,
            attempt.id
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        assert_eq!(count, 1);

        // ...and the first row was not overwritten.
        let after = fetch_by_attempt_id(&mut conn, attempt.id)
            .await
            .unwrap()
            .expect("row should still exist");
        assert_eq!(after.ciphertext, before.ciphertext);
        assert_eq!(after.nonce, before.nonce);
    }

    #[sqlx::test]
    async fn save_missing_attempt_is_not_found(pool: sqlx::PgPool) {
        let mut conn = pool.acquire().await.unwrap();

        let key = test_key();
        let missing = Uuid::now_v7();

        let storable = StorableAuthorization {
            code: "AUTH_ghost".to_string(),
            last4: Some("4242".to_string()),
            exp_month: Some("12".to_string()),
            exp_year: Some("2030".to_string()),
            brand: Some("visa".to_string()),
        };

        let err = save_authorization(&mut conn, missing, &storable, &key)
            .await
            .expect_err("save for missing attempt should fail");

        assert!(matches!(err, AppError::NotFound(_)));
    }
}
