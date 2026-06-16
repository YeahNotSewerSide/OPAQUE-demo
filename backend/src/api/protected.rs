use axum::{Json, extract::State, http::HeaderMap};
use base64::Engine as _;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};

use crate::{
    error::{AppError, Result},
    models::ProtectedResponse,
    state::SharedState,
};

#[derive(Debug, Serialize, Deserialize)]
struct JwtClaims {
    sub: String,
    exp: usize,
    aud: String,
    jti: String,
}

/// JWT-protected resource.
///
/// The JWT was signed with the OPAQUE session key — a key derived via 3DH
/// that was never transmitted over the wire. Pass the token as `Authorization: Bearer <token>`.
/// The server looks up the stored session key by `jti` claim and verifies the signature.
#[utoipa::path(
    get,
    path = "/api/protected",
    tag = "protected",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Access granted", body = ProtectedResponse),
        (status = 401, description = "Missing or invalid JWT", body = crate::models::ErrorResponse),
    )
)]
pub async fn protected(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Json<ProtectedResponse>> {
    let token = extract_bearer(&headers)
        .ok_or_else(|| AppError::Unauthorized("missing Authorization: Bearer header".into()))?;

    let jti = extract_jti_unverified(token)
        .ok_or_else(|| AppError::Unauthorized("invalid token format".into()))?;

    let active = state
        .active_tokens
        .get(&jti)
        .ok_or_else(|| AppError::Unauthorized("token not found or expired".into()))?;

    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_audience(&["access"]);

    let claims = jsonwebtoken::decode::<JwtClaims>(
        token,
        &DecodingKey::from_secret(&active.session_key),
        &validation,
    )
    .map_err(|_| AppError::Unauthorized("token signature invalid or expired".into()))?
    .claims;

    Ok(Json(ProtectedResponse {
        message: "You are authenticated via OPAQUE. The server verified your identity without \
                  ever seeing your password — the session key was derived via 3DH and never \
                  transmitted."
            .into(),
        username: claims.sub,
    }))
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("Authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn extract_jti_unverified(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    value.get("jti")?.as_str().map(|s| s.to_string())
}
