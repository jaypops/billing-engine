//! Sending auth emails.
//!
//! `Mailer` is an enum, not a trait object: `Plunk` for production, `Log`
//! for development (prints codes to the console, sends nothing), `Fake` for
//! tests. Errors never carry the request or response body, so a code or the
//! API key cannot reach a log line through them.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;

use crate::auth::codes::{CODE_TTL_MINUTES, CodePurpose};
use crate::config::MailConfig;

const PLUNK_SEND_URL: &str = "https://next-api.useplunk.com/v1/send";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum MailError {
    /// Plunk answered with a non-2xx status.
    #[error("mail provider rejected the request (status {status})")]
    Rejected { status: u16 },
    /// Timeout, connection failure or similar. The email may or may not have gone out.
    #[error("mail provider unreachable")]
    Network,
    /// A 2xx we could not understand, or `success: false`.
    #[error("mail provider returned an unusable response")]
    BadResponse,
}

#[derive(Clone)]
pub enum Mailer {
    Plunk(PlunkMailer),
    Log(LogMailer),
    Fake(FakeMailer),
}

impl Mailer {
    pub fn plunk(api_key: String) -> Self {
        Mailer::Plunk(PlunkMailer::new(api_key))
    }

    pub fn from_config(cfg: &MailConfig) -> Self {
        match cfg {
            MailConfig::Plunk { api_key } => Mailer::plunk(api_key.clone()),
            MailConfig::Log => Mailer::Log(LogMailer),
        }
    }

    /// Send a one-time code. Call this AFTER the transaction that stored the
    /// code has committed, and never while holding a connection.
    pub async fn send_code(
        &self,
        to: &str,
        purpose: CodePurpose,
        code: &str,
    ) -> Result<(), MailError> {
        match self {
            Mailer::Plunk(m) => m.send_code(to, purpose, code).await,
            Mailer::Log(m) => m.send_code(to, purpose, code),
            Mailer::Fake(m) => m.send_code(to, purpose, code),
        }
    }

    /// "Someone tried to sign up with your address, but you already have an
    /// account." Sent instead of a 409, so signup reveals nothing.
    pub async fn send_account_exists(&self, to: &str) -> Result<(), MailError> {
        match self {
            Mailer::Plunk(m) => m.send_account_exists(to).await,
            Mailer::Log(m) => m.send_account_exists(to),
            Mailer::Fake(m) => m.send_account_exists(to),
        }
    }
}

// --- templates ----------------------------------------------------------------

/// Subject and HTML template for a code email. The template holds the literal
/// placeholder `{{code}}`, which Plunk fills from `data`. The code never
/// appears in the subject.
pub fn render(purpose: CodePurpose) -> (&'static str, String) {
    let (subject, heading, intro) = match purpose {
        CodePurpose::EmailVerification => (
            "Verify your email",
            "Verify your email",
            "Use this code to finish creating your account.",
        ),
        CodePurpose::PasswordReset => (
            "Reset your password",
            "Reset your password",
            "Use this code to reset your password.",
        ),
    };

    let body = format!(
        "<div style=\"font-family:sans-serif;max-width:420px\">\
         <h2>{heading}</h2>\
         <p>{intro}</p>\
         <p style=\"font-size:32px;letter-spacing:6px;font-weight:bold\">{{{{code}}}}</p>\
         <p>This code expires in {CODE_TTL_MINUTES} minutes. \
         If you did not request it, you can ignore this email.</p>\
         </div>"
    );
    (subject, body)
}

pub fn render_account_exists() -> (&'static str, String) {
    (
        "You already have an account",
        "<div style=\"font-family:sans-serif;max-width:420px\">\
         <h2>You already have an account</h2>\
         <p>Someone, hopefully you, tried to sign up with this email address, \
         but an account already exists.</p>\
         <p>You can log in, or reset your password if you have forgotten it. \
         If this was not you, you can ignore this email.</p>\
         </div>"
            .to_string(),
    )
}

// --- Plunk ---------------------------------------------------------------------

#[derive(Clone)]
pub struct PlunkMailer {
    client: reqwest::Client,
    api_key: String,
    url: String,
}

// Hand-written so the API key can never be printed.
impl std::fmt::Debug for PlunkMailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlunkMailer")
            .field("api_key", &"<redacted>")
            .field("url", &self.url)
            .finish()
    }
}

#[derive(Deserialize)]
struct PlunkResponse {
    success: bool,
}

impl PlunkMailer {
    pub fn new(api_key: String) -> Self {
        Self::with_url(api_key, PLUNK_SEND_URL.to_string())
    }

    /// For fake-server tests later.
    pub fn with_url(api_key: String, url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .expect("reqwest client should build");
        Self {
            client,
            api_key,
            url,
        }
    }

    async fn send_code(
        &self,
        to: &str,
        purpose: CodePurpose,
        code: &str,
    ) -> Result<(), MailError> {
        let (subject, body) = render(purpose);
        self.post(to, subject, &body, serde_json::json!({ "code": code }))
            .await
    }

    async fn send_account_exists(&self, to: &str) -> Result<(), MailError> {
        let (subject, body) = render_account_exists();
        self.post(to, subject, &body, serde_json::json!({})).await
    }

    async fn post(
        &self,
        to: &str,
        subject: &str,
        body: &str,
        data: serde_json::Value,
    ) -> Result<(), MailError> {
        let payload = serde_json::json!({
            "to": to,
            "subject": subject,
            "body": body,
            "data": data,
        });

        let response = self
            .client
            .post(&self.url)
            .bearer_auth(&self.api_key)
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                // The reqwest error holds the URL and cause, never headers or body.
                tracing::warn!(
                    timeout = e.is_timeout(),
                    connect = e.is_connect(),
                    "plunk request failed: {e}"
                );
                MailError::Network
            })?;

        let status = response.status();
        if !status.is_success() {
            return Err(MailError::Rejected {
                status: status.as_u16(),
            });
        }

        let parsed: PlunkResponse = response.json().await.map_err(|_| MailError::BadResponse)?;
        if parsed.success {
            Ok(())
        } else {
            Err(MailError::BadResponse)
        }
    }
}

// --- Log (development) ------------------------------------------------------------

/// Development only: prints the code to the server log and sends nothing.
/// `Config` refuses to select it when `APP_ENV=production`.
#[derive(Debug, Clone, Copy)]
pub struct LogMailer;

impl LogMailer {
    fn send_code(&self, to: &str, purpose: CodePurpose, code: &str) -> Result<(), MailError> {
        tracing::warn!(
            to,
            purpose = purpose.as_str(),
            code,
            "DEV MAILER: nothing was sent. One-time code printed here"
        );
        Ok(())
    }

    fn send_account_exists(&self, to: &str) -> Result<(), MailError> {
        tracing::warn!(to, "DEV MAILER: nothing was sent. Would send 'you already have an account'");
        Ok(())
    }
}

// --- Fake (tests) --------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentEmail {
    pub to: String,
    pub purpose: CodePurpose,
    pub code: String,
}

/// Records what would have been sent. Cloning shares the same record, so a
/// test can keep one handle and give another to `AppState`.
#[derive(Debug, Clone, Default)]
pub struct FakeMailer {
    sent: Arc<Mutex<Vec<SentEmail>>>,
    notices: Arc<Mutex<Vec<String>>>,
    fail: bool,
}

impl FakeMailer {
    pub fn new() -> Self {
        Self::default()
    }

    /// A fake whose every send fails, for testing the failure path.
    pub fn failing() -> Self {
        Self {
            fail: true,
            ..Self::default()
        }
    }

    pub fn sent(&self) -> Vec<SentEmail> {
        self.sent.lock().unwrap().clone()
    }

    /// Addresses that were sent an "account already exists" notice.
    pub fn notices(&self) -> Vec<String> {
        self.notices.lock().unwrap().clone()
    }

    fn send_code(&self, to: &str, purpose: CodePurpose, code: &str) -> Result<(), MailError> {
        if self.fail {
            return Err(MailError::Network);
        }
        self.sent.lock().unwrap().push(SentEmail {
            to: to.to_string(),
            purpose,
            code: code.to_string(),
        });
        Ok(())
    }

    fn send_account_exists(&self, to: &str) -> Result<(), MailError> {
        if self.fail {
            return Err(MailError::Network);
        }
        self.notices.lock().unwrap().push(to.to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_carry_the_placeholder_and_never_the_code_in_the_subject() {
        for purpose in CodePurpose::ALL {
            let (subject, body) = render(purpose);
            assert!(body.contains("{{code}}"), "{purpose:?} body: {body}");
            assert!(!subject.contains("{{"), "{subject}");
            assert!(body.contains(&CODE_TTL_MINUTES.to_string()));
        }
    }

    #[test]
    fn purposes_get_different_subjects() {
        let (a, _) = render(CodePurpose::EmailVerification);
        let (b, _) = render(CodePurpose::PasswordReset);
        assert_ne!(a, b);
    }

    #[test]
    fn account_exists_template_has_no_placeholders() {
        let (subject, body) = render_account_exists();
        assert!(!subject.contains("{{"));
        assert!(!body.contains("{{"));
    }

    #[test]
    fn plunk_debug_redacts_the_api_key() {
        let m = PlunkMailer::new("sk_super_secret".to_string());
        let shown = format!("{m:?}");
        assert!(!shown.contains("sk_super_secret"), "{shown}");
        assert!(shown.contains("<redacted>"));
    }

    #[tokio::test]
    async fn fake_records_what_was_sent() {
        let fake = FakeMailer::new();
        let mailer = Mailer::Fake(fake.clone());

        mailer
            .send_code("a@example.com", CodePurpose::PasswordReset, "123456")
            .await
            .unwrap();
        mailer.send_account_exists("b@example.com").await.unwrap();

        assert_eq!(
            fake.sent(),
            vec![SentEmail {
                to: "a@example.com".into(),
                purpose: CodePurpose::PasswordReset,
                code: "123456".into(),
            }]
        );
        assert_eq!(fake.notices(), vec!["b@example.com".to_string()]);
    }

    #[tokio::test]
    async fn failing_fake_errors_and_records_nothing() {
        let fake = FakeMailer::failing();
        let mailer = Mailer::Fake(fake.clone());

        let result = mailer
            .send_code("a@example.com", CodePurpose::EmailVerification, "123456")
            .await;

        assert!(matches!(result, Err(MailError::Network)));
        assert!(fake.sent().is_empty());
        assert!(fake.notices().is_empty());
    }

    #[tokio::test]
    async fn log_mailer_succeeds_without_sending() {
        let mailer = Mailer::Log(LogMailer);
        mailer
            .send_code("a@example.com", CodePurpose::EmailVerification, "123456")
            .await
            .unwrap();
        mailer.send_account_exists("a@example.com").await.unwrap();
    }

    /// Real network call. Run deliberately:
    /// PLUNK_API_KEY=... PLUNK_TEST_TO=you@yourdomain.com \
    ///   cargo test plunk_real_send -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn plunk_real_send() {
        let key = std::env::var("PLUNK_API_KEY").expect("set PLUNK_API_KEY");
        let to = std::env::var("PLUNK_TEST_TO").expect("set PLUNK_TEST_TO");
        let mailer = Mailer::plunk(key);

        mailer
            .send_code(&to, CodePurpose::EmailVerification, "123456")
            .await
            .expect("Plunk should accept the send");
    }
}