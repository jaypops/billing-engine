use std::time::Duration;

use reqwest::{Client, Url};
use serde::de::DeserializeOwned;

use super::error::{PaystackError, is_uncertain};
use super::types::{
    InitializeTransactionData, InitializeTransactionRequest, PaystackResponse,
    VerifyTransactionData,
};

const BASE_URL: &str = "https://api.paystack.co";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct PaystackClient {
    http: Client,
    secret_key: String,
    base_url: Url,
}

impl PaystackClient {
    pub fn new(secret_key: String) -> Self {
        let http = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .unwrap_or_else(|e| panic!("failed to build reqwest client: {e}"));

        let base_url = Url::parse(BASE_URL).expect("BASE_URL is a valid absolute URL");

        Self {
            http,
            secret_key,
            base_url,
        }
    }

    fn endpoint(&self, segments: &[&str]) -> Url {
        let mut url = self.base_url.clone();
        url.path_segments_mut()
            .expect("BASE_URL must be a base URL")
            .extend(segments);
        url
    }

    pub async fn initialize_transaction(
        &self,
        req: &InitializeTransactionRequest,
    ) -> Result<InitializeTransactionData, PaystackError> {
        let url = self.endpoint(&["transaction", "initialize"]);
        let response = self
            .http
            .post(url)
            .bearer_auth(&self.secret_key)
            .json(req)
            .send()
            .await?;
        decode_envelope(response).await
    }

    pub async fn verify_transaction(
        &self,
        reference: &str,
    ) -> Result<VerifyTransactionData, PaystackError> {
        if reference.is_empty() || reference == "." || reference == ".." {
            return Err(PaystackError::InvalidInput(format!(
                "reference must be a non-empty, non-dot segment (got {reference:?})"
            )));
        }

        let url = self.endpoint(&["transaction", "verify", reference]);
        let response = self
            .http
            .get(url)
            .bearer_auth(&self.secret_key)
            .send()
            .await?;

        match decode_envelope(response).await {
            Err(PaystackError::Rejected {
                status: 404,
                message,
            }) => Err(PaystackError::NotFound { message }),
            other => other,
        }
    }
}

async fn decode_envelope<T: DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, PaystackError> {
    let http_status = response.status();

    let text = response.text().await.map_err(|e| {
        if is_uncertain(&e) {
            PaystackError::Network(e)
        } else {
            PaystackError::BadResponse(format!("http {http_status}: {e}"))
        }
    })?;

    let envelope = serde_json::from_str::<PaystackResponse<T>>(&text)
        .map_err(|e| PaystackError::BadResponse(format!("http {http_status}: {e}")))?;

    if !envelope.status {
        return Err(PaystackError::Rejected {
            status: http_status.as_u16(),
            message: envelope.message,
        });
    }

    if !http_status.is_success() {
        return Err(PaystackError::BadResponse(format!(
            "envelope status: true but http {http_status}"
        )));
    }

    envelope
        .data
        .ok_or_else(|| PaystackError::BadResponse("status: true but data was null".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paystack::types::InitializeTransactionRequest;

    fn test_client() -> PaystackClient {
        PaystackClient::new("sk_test_dummy".into())
    }

    #[test]
    fn endpoint_normal_reference() {
        let url = test_client().endpoint(&["transaction", "verify", "abc"]);
        assert_eq!(
            url.as_str(),
            "https://api.paystack.co/transaction/verify/abc"
        );
    }

    #[test]
    fn endpoint_slash_is_escaped() {
        let url = test_client().endpoint(&["transaction", "verify", "a/b"]);
        assert_eq!(
            url.as_str(),
            "https://api.paystack.co/transaction/verify/a%2Fb"
        );
    }

    #[test]
    fn endpoint_question_and_hash_are_escaped() {
        let url = test_client().endpoint(&["transaction", "verify", "a?b#c"]);
        assert_eq!(
            url.as_str(),
            "https://api.paystack.co/transaction/verify/a%3Fb%23c"
        );
    }

    #[test]
    fn endpoint_dot_segments_are_dropped_by_url_crate() {
        let url = test_client().endpoint(&["transaction", "verify", ".."]);
        assert_eq!(url.as_str(), "https://api.paystack.co/transaction/verify");
    }

    #[test]
    fn endpoint_empty_segment_is_appended() {
        let url = test_client().endpoint(&["transaction", "verify", ""]);
        assert_eq!(url.as_str(), "https://api.paystack.co/transaction/verify/");
    }

    #[tokio::test]
    async fn verify_rejects_empty_and_dot_references() {
        let client = test_client();
        for bad in ["", ".", ".."] {
            let err = client
                .verify_transaction(bad)
                .await
                .expect_err("should reject");
            assert!(matches!(err, PaystackError::InvalidInput(_)), "got {err:?}");
        }
    }

    #[tokio::test]
    #[ignore]
    async fn initialize_transaction_real_call() {
        dotenvy::dotenv().ok();

        let secret_key = std::env::var("PAYSTACK_SECRET_KEY")
            .expect("PAYSTACK_SECRET_KEY must be set to run this test");

        let client = PaystackClient::new(secret_key);

        let req = InitializeTransactionRequest {
            email: "test@example.com".to_string(),
            amount: 10_000,
            reference: format!("test-{}", uuid::Uuid::now_v7()),
            callback_url: Some("https://example.com/callback".to_string()),
            metadata: None,
        };

        let result = client.initialize_transaction(&req).await;

        match &result {
            Ok(data) => println!(
                "OK\n  authorization_url: {}\n  access_code: {}\n  reference: {}",
                data.authorization_url, data.access_code, data.reference
            ),
            Err(e) => println!("ERR: {e:?}"),
        }

        result.expect("initialize_transaction failed");
    }

    #[tokio::test]
    #[ignore]
    async fn verify_transaction_real_call() {
        dotenvy::dotenv().ok();

        let secret_key = std::env::var("PAYSTACK_SECRET_KEY")
            .expect("PAYSTACK_SECRET_KEY must be set to run this test");
        let reference = std::env::var("PAYSTACK_TEST_REFERENCE")
            .expect("PAYSTACK_TEST_REFERENCE must be set to run this test");

        let client = PaystackClient::new(secret_key);
        let result = client.verify_transaction(&reference).await;

        println!("reference: {reference}");
        println!("result: {result:?}");

        result.expect("verify_transaction failed");
    }
}
