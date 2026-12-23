use crate::auth::social::{self, LinkOutcome};
use axum::{Json, extract::State, http::StatusCode};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use utoipa::ToSchema;

use crate::{
    auth::{
        CurrentUser,
        client_ip::ClientIp,
        extractor::AuthUser,
        flows::{self, deliver_in_background},
        password::{hash_password, verify_password},
        rate_limit::{self, Action},
        session::{create_session, delete_session},
    },
    error::AppError,
    state::AppState,
};

// --- request and response types ---------------------------------------------

#[derive(Deserialize, ToSchema)]
pub struct SignupRequest {
    pub email: String,
    pub password: String,
}

#[derive(Deserialize, ToSchema)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Serialize, ToSchema)]
pub struct AuthResponse {
    pub token: String,
    pub user: CurrentUser,
}

#[derive(Serialize, ToSchema)]
pub struct MessageResponse {
    pub message: String,
}

#[derive(Deserialize, ToSchema)]
pub struct VerifyEmailRequest {
    pub email: String,
    /// The 6-digit code from the email.
    pub code: String,
}

#[derive(Deserialize, ToSchema)]
pub struct ResendVerificationRequest {
    pub email: String,
}

#[derive(Deserialize, ToSchema)]
pub struct ForgotPasswordRequest {
    pub email: String,
}

#[derive(Deserialize, ToSchema)]
pub struct ResetPasswordRequest {
    pub email: String,
    /// The 6-digit code from the email.
    pub code: String,
    pub new_password: String,
}

#[derive(Deserialize, ToSchema)]
pub struct GoogleLoginRequest {
    /// The ID token ("credential") Google gave the browser.
    pub credential: String,
}

// --- constants and helpers ----------------------------------------------------

const MIN_PASSWORD_LEN: usize = 8;
const MAX_PASSWORD_LEN: usize = 128;

const SIGNUP_MESSAGE: &str = "If this email can be registered, we have sent a 6-digit code to it. \
                              Enter it to verify your email.";
const RESEND_MESSAGE: &str = "If this account needs verification, we have sent a new code. \
                              You can request one every 60 seconds.";
const FORGOT_MESSAGE: &str = "If an account exists for this email, we have sent a 6-digit code to it. \
                              You can request one every 60 seconds.";

fn validate_password(password: &str) -> Result<(), AppError> {
    let len = password.chars().count();
    if len < MIN_PASSWORD_LEN {
        return Err(AppError::Validation(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    if len > MAX_PASSWORD_LEN {
        return Err(AppError::Validation(format!(
            "password must be at most {MAX_PASSWORD_LEN} characters"
        )));
    }
    Ok(())
}

/// Verified against when the email is unknown, so "no such user" costs as
/// much as "wrong password". Built once with the same settings as real hashes.
static DUMMY_HASH: OnceLock<String> = OnceLock::new();

fn dummy_hash() -> &'static str {
    DUMMY_HASH.get_or_init(|| {
        hash_password("dummy-password-for-timing").expect("dummy hash should build")
    })
}

/// The hash to verify against, and whether it belongs to a real password.
fn hash_for_login(stored: Option<&str>) -> (String, bool) {
    match stored {
        Some(hash) => (hash.to_string(), true),
        None => (dummy_hash().to_string(), false),
    }
}

// --- signup and email verification ----------------------------------------------

#[utoipa::path(
    post,
    path = "/auth/signup",
    tag = "auth",
    request_body = SignupRequest,
    responses(
        (status = 202, description = "Check your email for a code", body = MessageResponse),
        (status = 400, description = "Validation error"),
        (status = 429, description = "Too many requests"),
    )
)]
pub async fn signup(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(body): Json<SignupRequest>,
) -> Result<(StatusCode, Json<MessageResponse>), AppError> {
    let email = flows::normalize_email(&body.email)?;
    rate_limit::check(&state.db, Action::Signup, ip, Some(&email), Utc::now()).await?;
    validate_password(&body.password)?;

    // Hash even when the email turns out to be taken, so both cases cost the same.
    let password = body.password;
    let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    let outbound = flows::register(
        &state.db,
        &state.config.code_key,
        &email,
        &password_hash,
        Utc::now(),
    )
    .await?;
    deliver_in_background(state.mailer.clone(), outbound);

    Ok((
        StatusCode::ACCEPTED,
        Json(MessageResponse {
            message: SIGNUP_MESSAGE.into(),
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/auth/verify-email",
    tag = "auth",
    request_body = VerifyEmailRequest,
    responses(
        (status = 200, description = "Email verified", body = MessageResponse),
        (status = 400, description = "Invalid or expired code"),
        (status = 429, description = "Too many requests"),
    )
)]
pub async fn verify_email(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<VerifyEmailRequest>,
) -> Result<Json<MessageResponse>, AppError> {
    let email = flows::normalize_email(&req.email)?;
    rate_limit::check(&state.db, Action::VerifyEmail, ip, Some(&email), Utc::now()).await?;

    flows::verify_email(
        &state.db,
        &state.config.code_key,
        &email,
        req.code.trim(),
        Utc::now(),
    )
    .await?;

    Ok(Json(MessageResponse {
        message: "Email verified. You can now log in.".into(),
    }))
}

#[utoipa::path(
    post,
    path = "/auth/resend-verification",
    tag = "auth",
    request_body = ResendVerificationRequest,
    responses(
        (status = 202, description = "Always the same answer", body = MessageResponse),
        (status = 400, description = "Validation error"),
        (status = 429, description = "Too many requests"),
    )
)]
pub async fn resend_verification(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<ResendVerificationRequest>,
) -> Result<(StatusCode, Json<MessageResponse>), AppError> {
    let email = flows::normalize_email(&req.email)?;
    rate_limit::check(
        &state.db,
        Action::ResendVerification,
        ip,
        Some(&email),
        Utc::now(),
    )
    .await?;

    if let Some(outbound) =
        flows::resend_verification(&state.db, &state.config.code_key, &email, Utc::now()).await?
    {
        deliver_in_background(state.mailer.clone(), outbound);
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(MessageResponse {
            message: RESEND_MESSAGE.into(),
        }),
    ))
}

// --- login and logout -----------------------------------------------------------

#[utoipa::path(
    post,
    path = "/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, body = AuthResponse),
        (status = 401, description = "Invalid credentials"),
        (status = 403, description = "Email not verified"),
        (status = 429, description = "Too many requests"),
    )
)]
pub async fn login(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<LoginRequest>,
) -> Result<Json<AuthResponse>, AppError> {
    let email = req.email.trim().to_lowercase();
    rate_limit::check(&state.db, Action::Login, ip, Some(&email), Utc::now()).await?;

    if req.password.chars().count() > MAX_PASSWORD_LEN {
        return Err(AppError::Unauthorized("invalid credentials".into()));
    }

    let user = sqlx::query!(
        r#"
        SELECT id, email, is_admin, password_hash, email_verified_at
        FROM users
        WHERE email = $1
        "#,
        email
    )
    .fetch_optional(&state.db)
    .await?;

    // Always run one argon2 verification. Unknown users and Google-only
    // accounts (no password) are checked against a dummy hash and can never pass.
    let (hash, has_real_hash) =
        hash_for_login(user.as_ref().and_then(|u| u.password_hash.as_deref()));
    let password = req.password;
    let valid = tokio::task::spawn_blocking(move || verify_password(&password, &hash))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    let Some(user) = user.filter(|_| valid && has_real_hash) else {
        return Err(AppError::Unauthorized("invalid credentials".into()));
    };

    // Only after the password is right, so this reveals nothing to a stranger.
    if user.email_verified_at.is_none() {
        return Err(AppError::Forbidden("email not verified".into()));
    }

    let token = create_session(&state.db, user.id).await?;

    let user = CurrentUser {
        id: user.id,
        email: user.email,
        is_admin: user.is_admin,
    };

    Ok(Json(AuthResponse { token, user }))
}

#[utoipa::path(
    post,
    path = "/auth/logout",
    tag = "auth",
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 204, description = "Logged out"),
        (status = 401, description = "Missing, invalid or expired token"),
    )
)]
pub async fn logout(State(state): State<AppState>, auth: AuthUser) -> Result<StatusCode, AppError> {
    delete_session(&state.db, &auth.token).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/auth/me",
    tag = "auth",
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "Current user data", body = CurrentUser),
        (status = 401, description = "Missing, invalid or expired token"),
    )
)]
pub async fn me(auth: AuthUser) -> Json<CurrentUser> {
    Json(auth.user)
}

// --- forgotten password ----------------------------------------------------------

#[utoipa::path(
    post,
    path = "/auth/forgot-password",
    tag = "auth",
    request_body = ForgotPasswordRequest,
    responses(
        (status = 202, description = "Always the same answer", body = MessageResponse),
        (status = 400, description = "Validation error"),
        (status = 429, description = "Too many requests"),
    )
)]
pub async fn forgot_password(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<ForgotPasswordRequest>,
) -> Result<(StatusCode, Json<MessageResponse>), AppError> {
    let email = flows::normalize_email(&req.email)?;
    rate_limit::check(
        &state.db,
        Action::ForgotPassword,
        ip,
        Some(&email),
        Utc::now(),
    )
    .await?;

    if let Some(outbound) =
        flows::forgot_password(&state.db, &state.config.code_key, &email, Utc::now()).await?
    {
        deliver_in_background(state.mailer.clone(), outbound);
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(MessageResponse {
            message: FORGOT_MESSAGE.into(),
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/auth/reset-password",
    tag = "auth",
    request_body = ResetPasswordRequest,
    responses(
        (status = 200, description = "Password changed; all sessions revoked", body = MessageResponse),
        (status = 400, description = "Invalid password or invalid/expired code"),
        (status = 429, description = "Too many requests"),
    )
)]
pub async fn reset_password(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<ResetPasswordRequest>,
) -> Result<Json<MessageResponse>, AppError> {
    let email = flows::normalize_email(&req.email)?;
    rate_limit::check(
        &state.db,
        Action::ResetPassword,
        ip,
        Some(&email),
        Utc::now(),
    )
    .await?;
    validate_password(&req.new_password)?;

    // Hash for every request, before the code is checked, so the cost does
    // not reveal whether the code was right.
    let new_password = req.new_password;
    let new_hash = tokio::task::spawn_blocking(move || hash_password(&new_password))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    flows::reset_password(
        &state.db,
        &state.config.code_key,
        &email,
        req.code.trim(),
        &new_hash,
        Utc::now(),
    )
    .await?;

    Ok(Json(MessageResponse {
        message: "Password updated. Please log in with your new password.".into(),
    }))
}

#[utoipa::path(
    post,
    path = "/auth/google",
    tag = "auth",
    request_body = GoogleLoginRequest,
    responses(
        (status = 200, description = "Signed in", body = AuthResponse),
        (status = 401, description = "Invalid Google credential, or unverified Google email"),
        (status = 409, description = "Account already linked to a different Google account"),
        (status = 429, description = "Too many requests"),
    )
)]
pub async fn google_login(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<GoogleLoginRequest>,
) -> Result<Json<AuthResponse>, AppError> {
    rate_limit::check(&state.db, Action::GoogleLogin, ip, None, Utc::now()).await?;

    let credential = req.credential.trim();
    if credential.is_empty() || credential.len() > 4096 {
        return Err(AppError::Unauthorized("invalid Google credential".into()));
    }

    let identity = state.google.verify(credential).await?;
    let login = social::login_with_google(&state.db, &identity, Utc::now()).await?;
    tracing::info!(user_id = %login.user.id, outcome = ?login.outcome, "google sign-in");

    let token = create_session(&state.db, login.user.id).await?;
    Ok(Json(AuthResponse {
        token,
        user: login.user,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_password_is_never_a_real_hash() {
        let (_, real) = hash_for_login(None);
        assert!(!real, "Google-only and unknown users must never pass");
    }

    #[test]
    fn a_stored_hash_is_used_as_it_is() {
        let (hash, real) = hash_for_login(Some("stored-hash"));
        assert_eq!(hash, "stored-hash");
        assert!(real);
    }
}
