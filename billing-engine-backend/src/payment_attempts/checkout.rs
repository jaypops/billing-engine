use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::AppError,
    paystack::{
        client::PaystackClient, error::PaystackError, types::InitializeTransactionRequest,
    },
};

use super::{
    model::PaymentStatus,
    service::{
        create_pending, fetch_customer_email, record_checkout, transition_attempt_status,
    },
};

pub fn new_reference() -> String {
    format!("pay-{}", Uuid::now_v7())
}

fn status_for_initialize_error(err: &PaystackError) -> PaymentStatus {
    match err {
        PaystackError::Rejected { status, .. } if *status >= 500 => PaymentStatus::Unknown,
        PaystackError::Rejected { .. } => PaymentStatus::Failed,
        PaystackError::Network(_) => PaymentStatus::Unknown,
        PaystackError::BadResponse(_) => PaymentStatus::Unknown,
        PaystackError::InvalidInput(_) => PaymentStatus::Failed,
        PaystackError::NotFound { .. } => PaymentStatus::Unknown,
    }
}

/// Paystack must echo back the reference we asked for. If it doesn't, the
/// checkout it created can never be matched to our attempt.
fn ensure_same_reference(requested: &str, returned: &str) -> Result<(), PaystackError> {
    if requested == returned {
        Ok(())
    } else {
        Err(PaystackError::BadResponse(format!(
            "paystack returned reference {returned} for requested {requested}"
        )))
    }
}

#[derive(Serialize, ToSchema)]
pub struct CheckoutResponse {
    pub authorization_url: String,
    pub reference: String,
}

pub async fn initialize_checkout(
    pool: &PgPool,
    paystack: &PaystackClient,
    subscription_id: Uuid,
    owner: Option<Uuid>,
) -> Result<CheckoutResponse, AppError> {
    let mut tx = pool.begin().await?;

    let attempt = create_pending(&mut tx, subscription_id, owner, &new_reference()).await?;

    // create_pending authorized the caller in this same transaction, so the
    // ownership check has already passed and fetch_customer_email needs none.
    let email = fetch_customer_email(&mut tx, subscription_id).await?;

    // Commit before the network call: the pending row must exist first, and no
    // connection should be held open while we wait on Paystack.
    tx.commit().await?;

    let request = InitializeTransactionRequest {
        email,
        amount: attempt.amount,
        reference: attempt.reference.clone(),
        callback_url: None,
        metadata: Some(json!({ "payment_attempt_id": attempt.id.to_string() })),
    };

    let data = match paystack.initialize_transaction(&request).await {
        Ok(data) => data,
        Err(paystack_err) => {
            settle_failed_initialize(pool, attempt.id, subscription_id, &paystack_err).await;
            return Err(AppError::from(paystack_err));
        }
    };

    if let Err(mismatch) = ensure_same_reference(&attempt.reference, &data.reference) {
        tracing::error!(
            %subscription_id,
            attempt_id = %attempt.id,
            ?mismatch,
            "paystack returned a different reference than requested"
        );
        settle_failed_initialize(pool, attempt.id, subscription_id, &mismatch).await;
        return Err(AppError::from(mismatch));
    }

    if let Err(db_err) =
        try_record_checkout(pool, attempt.id, &data.authorization_url, &data.access_code).await
    {
        tracing::error!(
            %subscription_id,
            attempt_id = %attempt.id,
            ?db_err,
            reference = %attempt.reference,
            "could not save checkout details after Paystack initialized; \
             attempt left pending, reference is still verifiable"
        );
    }

    Ok(CheckoutResponse {
        authorization_url: data.authorization_url,
        reference: attempt.reference,
    })
}

/// Saves the checkout details in its own short transaction. An early `?`
/// drops the transaction, which rolls it back.
async fn try_record_checkout(
    pool: &PgPool,
    attempt_id: Uuid,
    authorization_url: &str,
    access_code: &str,
) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    record_checkout(&mut tx, attempt_id, authorization_url, access_code).await?;
    tx.commit().await?;
    Ok(())
}

/// Moves the attempt to the status the error calls for. It never returns an
/// error: the caller returns the original Paystack error, and anything that
/// goes wrong here is only logged.
async fn settle_failed_initialize(
    pool: &PgPool,
    attempt_id: Uuid,
    subscription_id: Uuid,
    err: &PaystackError,
) {
    let target = status_for_initialize_error(err);

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(begin_err) => {
            tracing::error!(
                %subscription_id,
                %attempt_id,
                ?err,
                ?begin_err,
                "could not begin transaction to settle the attempt; original error wins"
            );
            return;
        }
    };

    let transitioned = transition_attempt_status(&mut tx, attempt_id, target).await;

    match transitioned {
        Ok(_) => {
            if let Err(commit_err) = tx.commit().await {
                tracing::error!(
                    %subscription_id,
                    %attempt_id,
                    ?err,
                    ?commit_err,
                    "commit of the failure transition failed"
                );
            }
        }
        Err(transition_err) => {
            tracing::error!(
                %subscription_id,
                %attempt_id,
                ?err,
                ?transition_err,
                "could not move the attempt after a Paystack error; original error wins"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_uses_only_safe_characters() {
        let reference = new_reference();
        assert!(
            reference
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "reference contains unsafe characters: {reference}"
        );
    }

    #[test]
    fn rejected_4xx_maps_to_failed() {
        let err = PaystackError::Rejected {
            status: 400,
            message: "bad amount".into(),
        };
        assert_eq!(status_for_initialize_error(&err), PaymentStatus::Failed);
    }

    #[test]
    fn rejected_499_maps_to_failed() {
        let err = PaystackError::Rejected {
            status: 499,
            message: "client closed".into(),
        };
        assert_eq!(status_for_initialize_error(&err), PaymentStatus::Failed);
    }

    #[test]
    fn rejected_500_maps_to_unknown() {
        let err = PaystackError::Rejected {
            status: 500,
            message: "server error".into(),
        };
        assert_eq!(status_for_initialize_error(&err), PaymentStatus::Unknown);
    }

    #[test]
    fn rejected_502_maps_to_unknown() {
        let err = PaystackError::Rejected {
            status: 502,
            message: "bad gateway".into(),
        };
        assert_eq!(status_for_initialize_error(&err), PaymentStatus::Unknown);
    }

    #[test]
    fn bad_response_maps_to_unknown() {
        let err = PaystackError::BadResponse("garbage".into());
        assert_eq!(status_for_initialize_error(&err), PaymentStatus::Unknown);
    }

    #[test]
    fn invalid_input_maps_to_failed() {
        let err = PaystackError::InvalidInput("missing field".into());
        assert_eq!(status_for_initialize_error(&err), PaymentStatus::Failed);
    }

    #[test]
    fn not_found_maps_to_unknown() {
        let err = PaystackError::NotFound {
            message: "unexpected".into(),
        };
        assert_eq!(status_for_initialize_error(&err), PaymentStatus::Unknown);
    }

    #[test]
    fn matching_reference_is_accepted() {
        assert!(ensure_same_reference("pay-abc", "pay-abc").is_ok());
    }

    #[test]
    fn mismatched_reference_is_unusable_and_leaves_attempt_unknown() {
        let err = ensure_same_reference("pay-abc", "pay-other")
            .expect_err("different references must be rejected");
        assert!(matches!(err, PaystackError::BadResponse(_)));
        assert_eq!(status_for_initialize_error(&err), PaymentStatus::Unknown);
    }
}