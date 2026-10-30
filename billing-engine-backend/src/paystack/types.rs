use serde::{Deserialize, Deserializer, Serialize};

#[derive(Debug, Serialize)]
pub struct InitializeTransactionRequest {
    pub email: String,
    pub amount: i64,
    pub reference: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct PaystackResponse<T> {
    pub status: bool,
    pub message: String,
    pub data: Option<T>,
}

#[derive(Debug, Deserialize)]
pub struct InitializeTransactionData {
    pub authorization_url: String,
    pub access_code: String,
    pub reference: String,
}

fn deserialize_metadata<'de, D>(d: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match opt {
        Some(serde_json::Value::String(s)) if s.is_empty() => None,
        other => other,
    })
}

#[derive(Debug, Deserialize)]
pub struct VerifyTransactionData {
    pub status: TransactionStatus,
    pub amount: i64,
    pub currency: String,
    pub reference: String,
    pub authorization: Option<TransactionAuthorization>,
    pub gateway_response: Option<String>,
    #[serde(default, deserialize_with = "deserialize_metadata")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum TransactionStatus {
    Success,
    Failed,
    Abandoned,
    Ongoing,
    Pending,
    Processing,
    Queued,
    Reversed,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
pub struct TransactionAuthorization {
    pub authorization_code: Option<String>,
    pub reusable: Option<bool>,
    pub bin: Option<String>,
    #[serde(rename = "last4")]
    pub last4: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub card_type: Option<String>,
    pub bank: Option<String>,
    pub brand: Option<String>,
}

impl std::fmt::Debug for TransactionAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransactionAuthorization")
            .field(
                "authorization_code",
                &self.authorization_code.as_ref().map(|_| "<redacted>"),
            )
            .field("reusable", &self.reusable)
            .field("bin", &self.bin)
            .field("last4", &self.last4)
            .field("exp_month", &self.exp_month)
            .field("exp_year", &self.exp_year)
            .field("card_type", &self.card_type)
            .field("bank", &self.bank)
            .field("brand", &self.brand)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct StorableAuthorization {
    pub code: String,
    pub last4: Option<String>,
    pub brand: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
}

impl std::fmt::Debug for StorableAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorableAuthorization")
            .field("code", &"<redacted>")
            .field("last4", &self.last4)
            .field("brand", &self.brand)
            .field("exp_month", &self.exp_month)
            .field("exp_year", &self.exp_year)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationError {
    NotSuccessful(TransactionStatus),
    NoAuthorization,
    NoAuthorizationCode,
    NotReusable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaymentOutcomeError {
    NotSuccessful(TransactionStatus),
    AmountMismatch { expected: i64, actual: i64 },
    CurrencyMismatch { expected: String, actual: String },
    ReferenceMismatch { expected: String, actual: String },
}

impl VerifyTransactionData {
    pub fn check_payment(
        &self,
        expected_amount: i64,
        expected_currency: &str,
        expected_reference: &str,
    ) -> Result<(), PaymentOutcomeError> {
        match &self.status {
            TransactionStatus::Success => {}
            TransactionStatus::Failed
            | TransactionStatus::Abandoned
            | TransactionStatus::Ongoing
            | TransactionStatus::Pending
            | TransactionStatus::Processing
            | TransactionStatus::Queued
            | TransactionStatus::Reversed
            | TransactionStatus::Unknown => {
                return Err(PaymentOutcomeError::NotSuccessful(self.status.clone()));
            }
        }

        if self.amount != expected_amount {
            return Err(PaymentOutcomeError::AmountMismatch {
                expected: expected_amount,
                actual: self.amount,
            });
        }

        if self.currency != expected_currency {
            return Err(PaymentOutcomeError::CurrencyMismatch {
                expected: expected_currency.to_string(),
                actual: self.currency.clone(),
            });
        }

        if self.reference != expected_reference {
            return Err(PaymentOutcomeError::ReferenceMismatch {
                expected: expected_reference.to_string(),
                actual: self.reference.clone(),
            });
        }

        Ok(())
    }

    pub fn storable_authorization(&self) -> Result<StorableAuthorization, AuthorizationError> {
        match &self.status {
            TransactionStatus::Success => {}
            TransactionStatus::Failed
            | TransactionStatus::Abandoned
            | TransactionStatus::Ongoing
            | TransactionStatus::Pending
            | TransactionStatus::Processing
            | TransactionStatus::Queued
            | TransactionStatus::Reversed
            | TransactionStatus::Unknown => {
                return Err(AuthorizationError::NotSuccessful(self.status.clone()));
            }
        }

        let auth = self
            .authorization
            .as_ref()
            .ok_or(AuthorizationError::NoAuthorization)?;

        let code = auth
            .authorization_code
            .as_ref()
            .ok_or(AuthorizationError::NoAuthorizationCode)?;

        if auth.reusable != Some(true) {
            return Err(AuthorizationError::NotReusable);
        }

        Ok(StorableAuthorization {
            code: code.clone(),
            last4: auth.last4.clone(),
            brand: auth.brand.clone(),
            exp_month: auth.exp_month.clone(),
            exp_year: auth.exp_year.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(body: &str) -> PaystackResponse<VerifyTransactionData> {
        serde_json::from_str(body).expect("synthetic body must parse")
    }

    #[test]
    fn paid_card_parses_and_yields_storable_authorization() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "success",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-paid",
                "authorization": {
                    "authorization_code": "AUTH_test123",
                    "reusable": true,
                    "last4": "4081",
                    "brand": "visa",
                    "exp_month": "12",
                    "exp_year": "2030"
                }
            }
        }"#;

        let env = parse(body);
        let data = env.data.expect("data present");
        let auth = data
            .storable_authorization()
            .expect("paid + reusable card is storable");
        assert_eq!(auth.code, "AUTH_test123");
        assert_eq!(auth.last4.as_deref(), Some("4081"));
        assert_eq!(auth.brand.as_deref(), Some("visa"));
        assert_eq!(auth.exp_month.as_deref(), Some("12"));
        assert_eq!(auth.exp_year.as_deref(), Some("2030"));
    }

    #[test]
    fn declined_yields_nothing() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "failed",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-declined",
                "authorization": {
                    "authorization_code": "AUTH_declined",
                    "reusable": true
                }
            }
        }"#;

        let env = parse(body);
        let data = env.data.expect("data present");
        let err = data
            .storable_authorization()
            .expect_err("declined is not storable");
        assert!(matches!(
            err,
            AuthorizationError::NotSuccessful(TransactionStatus::Failed)
        ));
    }

    #[test]
    fn unpaid_with_empty_authorization_object_parses_and_yields_not_successful() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "abandoned",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-unpaid-empty-auth",
                "authorization": {}
            }
        }"#;

        let data = parse(body).data.expect("data present");
        assert!(
            data.authorization.is_some(),
            "empty object deserializes to Some"
        );
        let err = data
            .storable_authorization()
            .expect_err("unpaid is not storable");
        assert!(matches!(
            err,
            AuthorizationError::NotSuccessful(TransactionStatus::Abandoned)
        ));
    }

    #[test]
    fn unpaid_with_explicit_null_fields_parses_and_yields_not_successful() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "abandoned",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-unpaid-null-fields",
                "authorization": {
                    "authorization_code": null,
                    "reusable": null,
                    "last4": null,
                    "brand": null,
                    "exp_month": null,
                    "exp_year": null
                }
            }
        }"#;

        let data = parse(body).data.expect("data present");
        assert!(data.authorization.is_some());
        let err = data
            .storable_authorization()
            .expect_err("unpaid is not storable");
        assert!(matches!(
            err,
            AuthorizationError::NotSuccessful(TransactionStatus::Abandoned)
        ));
    }

    #[test]
    fn missing_authorization_key_parses_and_yields_not_successful() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "abandoned",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-unpaid-no-auth-key"
            }
        }"#;

        let data = parse(body).data.expect("data present");
        assert!(data.authorization.is_none());
        let err = data
            .storable_authorization()
            .expect_err("unpaid is not storable");
        assert!(matches!(
            err,
            AuthorizationError::NotSuccessful(TransactionStatus::Abandoned)
        ));
    }

    #[test]
    fn metadata_as_empty_string_parses_as_absent() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "abandoned",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-meta-empty-string",
                "metadata": ""
            }
        }"#;

        let data = parse(body).data.expect("data present");
        assert!(data.metadata.is_none());
    }

    #[test]
    fn metadata_as_object_parses() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "abandoned",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-meta-object",
                "metadata": { "plan": "monthly", "user_id": "u_123" }
            }
        }"#;

        let data = parse(body).data.expect("data present");
        let meta = data.metadata.expect("object metadata present");
        assert_eq!(meta["plan"], "monthly");
    }

    #[test]
    fn metadata_as_null_parses_as_absent() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "abandoned",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-meta-null",
                "metadata": null
            }
        }"#;

        let data = parse(body).data.expect("data present");
        assert!(data.metadata.is_none());
    }

    #[test]
    fn success_without_authorization_is_loud() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "success",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-noauth"
            }
        }"#;

        let data = parse(body).data.expect("data present");
        let err = data
            .storable_authorization()
            .expect_err("success without auth is not storable");
        assert!(matches!(err, AuthorizationError::NoAuthorization));
    }

    #[test]
    fn success_without_code_is_loud() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "success",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-nocode",
                "authorization": { "reusable": true }
            }
        }"#;

        let data = parse(body).data.expect("data present");
        let err = data
            .storable_authorization()
            .expect_err("success without code is not storable");
        assert!(matches!(err, AuthorizationError::NoAuthorizationCode));
    }

    #[test]
    fn success_but_not_reusable_is_visible_not_silent() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "success",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-transfer",
                "authorization": {
                    "authorization_code": "AUTH_transfer",
                    "reusable": false,
                    "bank": "Test Bank"
                }
            }
        }"#;

        let data = parse(body).data.expect("data present");
        let err = data
            .storable_authorization()
            .expect_err("non-reusable is not storable");
        assert!(matches!(err, AuthorizationError::NotReusable));
    }

    #[test]
    fn unknown_status_parses_and_is_not_storable() {
        let body = r#"{
            "status": true,
            "message": "Verification successful",
            "data": {
                "status": "something_paystack_added_later",
                "amount": 10000,
                "currency": "NGN",
                "reference": "test-ref-future"
            }
        }"#;

        let data = parse(body).data.expect("data present");
        assert_eq!(data.status, TransactionStatus::Unknown);
        let err = data
            .storable_authorization()
            .expect_err("unknown is not storable");
        assert!(matches!(
            err,
            AuthorizationError::NotSuccessful(TransactionStatus::Unknown)
        ));
    }

    #[test]
    fn check_payment_accepts_matching_amount_currency_reference() {
        let body = r#"{
            "status": true, "message": "ok",
            "data": {
                "status": "success",
                "amount": 10000,
                "currency": "NGN",
                "reference": "ref-match",
                "authorization": { "authorization_code": "AUTH_x", "reusable": true }
            }
        }"#;
        let data = parse(body).data.expect("data present");
        data.check_payment(10000, "NGN", "ref-match")
            .expect("should match");
    }

    #[test]
    fn check_payment_rejects_amount_mismatch() {
        let body = r#"{
            "status": true, "message": "ok",
            "data": { "status": "success", "amount": 5000, "currency": "NGN",
                      "reference": "ref-amt" }
        }"#;
        let data = parse(body).data.expect("data present");
        let err = data.check_payment(10000, "NGN", "ref-amt").unwrap_err();
        assert_eq!(
            err,
            PaymentOutcomeError::AmountMismatch {
                expected: 10000,
                actual: 5000
            }
        );
    }

    #[test]
    fn check_payment_rejects_currency_mismatch() {
        let body = r#"{
            "status": true, "message": "ok",
            "data": { "status": "success", "amount": 10000, "currency": "USD",
                      "reference": "ref-cur" }
        }"#;
        let data = parse(body).data.expect("data present");
        let err = data.check_payment(10000, "NGN", "ref-cur").unwrap_err();
        assert_eq!(
            err,
            PaymentOutcomeError::CurrencyMismatch {
                expected: "NGN".into(),
                actual: "USD".into()
            }
        );
    }

    #[test]
    fn check_payment_rejects_reference_mismatch() {
        let body = r#"{
            "status": true, "message": "ok",
            "data": { "status": "success", "amount": 10000, "currency": "NGN",
                      "reference": "ref-other" }
        }"#;
        let data = parse(body).data.expect("data present");
        let err = data
            .check_payment(10000, "NGN", "ref-expected")
            .unwrap_err();
        assert_eq!(
            err,
            PaymentOutcomeError::ReferenceMismatch {
                expected: "ref-expected".into(),
                actual: "ref-other".into()
            }
        );
    }

    #[test]
    fn check_payment_rejects_non_success_status() {
        let body = r#"{
            "status": true, "message": "ok",
            "data": { "status": "abandoned", "amount": 10000, "currency": "NGN",
                      "reference": "ref-abandoned" }
        }"#;
        let data = parse(body).data.expect("data present");
        let err = data
            .check_payment(10000, "NGN", "ref-abandoned")
            .unwrap_err();
        assert_eq!(
            err,
            PaymentOutcomeError::NotSuccessful(TransactionStatus::Abandoned)
        );
    }

    #[test]
    fn check_payment_succeeds_without_authorization() {
        let body = r#"{
            "status": true, "message": "ok",
            "data": { "status": "success", "amount": 10000, "currency": "NGN",
                      "reference": "ref-transfer" }
        }"#;
        let data = parse(body).data.expect("data present");
        data.check_payment(10000, "NGN", "ref-transfer")
            .expect("payment is real");
        let err = data.storable_authorization().unwrap_err();
        assert_eq!(err, AuthorizationError::NoAuthorization);
    }

    #[test]
    fn authorization_code_is_redacted_in_debug() {
        let auth = TransactionAuthorization {
            authorization_code: Some("AUTH_secret".into()),
            reusable: Some(true),
            bin: None,
            last4: Some("4081".into()),
            exp_month: None,
            exp_year: None,
            card_type: None,
            bank: None,
            brand: None,
        };
        let s = format!("{auth:?}");
        assert!(!s.contains("AUTH_secret"), "code leaked: {s}");
        assert!(s.contains("<redacted>"), "expected redaction marker: {s}");
    }

    #[test]
    fn absent_code_is_distinguishable_from_redacted_in_debug() {
        let auth = TransactionAuthorization {
            authorization_code: None,
            reusable: None,
            bin: None,
            last4: None,
            exp_month: None,
            exp_year: None,
            card_type: None,
            bank: None,
            brand: None,
        };
        let s = format!("{auth:?}");
        assert!(s.contains("None"), "expected None for absent code: {s}");
        assert!(!s.contains("<redacted>"));
    }

    #[test]
    fn storable_authorization_debug_redacts_code() {
        let auth = StorableAuthorization {
            code: "AUTH_secret".into(),
            last4: Some("4081".into()),
            brand: Some("visa".into()),
            exp_month: None,
            exp_year: None,
        };
        let s = format!("{auth:?}");
        assert!(!s.contains("AUTH_secret"), "code leaked: {s}");
        assert!(s.contains("<redacted>"));
    }
}
