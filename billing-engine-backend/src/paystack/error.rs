use crate::error::AppError;

#[derive(Debug)]
pub enum PaystackError {
    Network(reqwest::Error),
    Rejected { status: u16, message: String },
    NotFound { message: String },
    InvalidInput(String),
    BadResponse(String),
}

pub(crate) fn is_uncertain(e: &reqwest::Error) -> bool {
    e.is_timeout() || e.is_connect() || e.is_request() || e.is_body()
}

impl From<reqwest::Error> for PaystackError {
    fn from(e: reqwest::Error) -> Self {
        if is_uncertain(&e) {
            PaystackError::Network(e)
        } else {
            PaystackError::BadResponse(e.to_string())
        }
    }
}

impl std::fmt::Display for PaystackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PaystackError::Network(e) => write!(f, "paystack network error: {e}"),
            PaystackError::Rejected { status, message } => {
                write!(f, "paystack rejected ({status}): {message}")
            }
            PaystackError::NotFound { message } => {
                write!(f, "paystack not found: {message}")
            }
            PaystackError::BadResponse(msg) => write!(f, "paystack bad response: {msg}"),
            PaystackError::InvalidInput(msg) => write!(f, "paystack invalid input: {msg}"),
        }
    }
}

impl std::error::Error for PaystackError {}

impl From<PaystackError> for AppError {
    fn from(e: PaystackError) -> Self {
        match e {
            PaystackError::Network(inner) => {
                tracing::error!(error = ?inner, "paystack network error");
                AppError::Internal("paystack request failed".into())
            }
            PaystackError::BadResponse(msg) => {
                tracing::error!(%msg, "paystack bad response");
                AppError::Internal("paystack returned an unusable response".into())
            }
            PaystackError::NotFound { message } => {
                tracing::info!(%message, "paystack: unknown reference");
                AppError::NotFound(message)
            }
            PaystackError::InvalidInput(msg) => {
                tracing::error!(%msg, "paystack invalid input — caller bug");
                AppError::Internal("invalid paystack request".into())
            }
            PaystackError::Rejected { status, message } => match status {
                400 | 402 | 422 => AppError::Validation(message),

                401 | 403 => {
                    tracing::error!(status, %message, "paystack auth failure — check secret key");
                    AppError::Internal("paystack misconfigured".into())
                }

                404 => {
                    tracing::error!(status, %message, "paystack 404 — check base URL/path");
                    AppError::Internal("paystack misconfigured".into())
                }

                409 => {
                    tracing::error!(status, %message, "paystack 409");
                    AppError::Internal("paystack conflict".into())
                }

                429 => {
                    tracing::error!(status, %message, "paystack rate limited");
                    AppError::Internal("paystack rate limited".into())
                }

                _ => {
                    tracing::error!(status, %message, "paystack unexpected status");
                    AppError::Internal("paystack error".into())
                }
            },
        }
    }
}
