use axum::{Json, extract::State};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use jsonwebtoken::Header;
use opaque_framework::wire_structs::{Ke1, Ke3};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::{AppError, Result},
    models::*,
    state::{ActiveToken, PendingSession, SharedState},
};

#[derive(Debug, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub exp: usize,
    pub aud: String,
    pub jti: String,
}

/// Begin OPAQUE login — AKE step 1 (server).
///
/// The client sends KE1 (blinded element + ephemeral keypair).
/// The server evaluates the OPRF, unmasks the envelope, and performs the
/// first leg of 3DH, returning KE2 (evaluated element, masked envelope, server MAC).
#[utoipa::path(
    post,
    path = "/api/login/start",
    tag = "login",
    request_body = LoginStartRequest,
    responses(
        (status = 200, description = "KE2 returned", body = LoginStartResponse),
        (status = 400, description = "Bad request", body = ErrorResponse),
        (status = 404, description = "Username not found", body = ErrorResponse),
    )
)]
pub async fn login_start(
    State(state): State<SharedState>,
    Json(req): Json<LoginStartRequest>,
) -> Result<Json<LoginStartResponse>> {
    let record_entry = state
        .user_records
        .get(&req.username)
        .ok_or_else(|| AppError::NotFound(format!("user '{}' not found", req.username)))?;

    let blinded_element: [u8; 32] = B64
        .decode(&req.blinded_element)
        .map_err(|_| AppError::BadRequest("invalid base64 for blinded_element".into()))?
        .try_into()
        .map_err(|_| AppError::BadRequest("blinded_element must be 32 bytes".into()))?;

    let client_nonce: [u8; 32] = B64
        .decode(&req.client_nonce)
        .map_err(|_| AppError::BadRequest("invalid base64 for client_nonce".into()))?
        .try_into()
        .map_err(|_| AppError::BadRequest("client_nonce must be 32 bytes".into()))?;

    let client_ephemeral_pk: [u8; 32] = B64
        .decode(&req.client_ephemeral_pk)
        .map_err(|_| AppError::BadRequest("invalid base64 for client_ephemeral_pk".into()))?
        .try_into()
        .map_err(|_| AppError::BadRequest("client_ephemeral_pk must be 32 bytes".into()))?;

    let ke1 = Ke1 {
        blinded_element,
        client_nonce,
        client_ephemeral_pk,
    };

    let mut session = state
        .server
        .initiate_session(req.username.as_bytes().to_vec());

    let ke2 = session
        .login_start(&ke1, &record_entry.record, req.username.as_bytes())
        .map_err(|e| AppError::Internal(anyhow::anyhow!(e)))?;

    let session_id = Uuid::new_v4().to_string();
    state.pending_sessions.insert(
        session_id.clone(),
        PendingSession::Login {
            session,
            username: req.username,
        },
    );

    Ok(Json(LoginStartResponse {
        session_id,
        evaluated_element: B64.encode(ke2.evaluated_element),
        envelope_nonce: B64.encode(ke2.envelope_nonce),
        envelope_auth_tag: B64.encode(ke2.envelope_auth_tag),
        server_public_key: B64.encode(ke2.server_public_key),
        server_nonce: B64.encode(ke2.server_nonce),
        server_ephemeral_pk: B64.encode(ke2.server_ephemeral_pk),
        server_mac: B64.encode(ke2.server_mac),
    }))
}

/// Complete OPAQUE login — AKE step 2 (server).
///
/// The client sends KE3 (client MAC) proving it holds the correct password-derived key.
/// On success the server issues a JWT signed with the shared session key — a key
/// that neither side transmitted and that an observer cannot derive.
#[utoipa::path(
    post,
    path = "/api/login/finish",
    tag = "login",
    request_body = LoginFinishRequest,
    responses(
        (status = 200, description = "Authenticated; JWT returned", body = LoginFinishResponse),
        (status = 400, description = "Bad request or invalid session", body = ErrorResponse),
        (status = 401, description = "Client MAC verification failed (wrong password)", body = ErrorResponse),
    )
)]
pub async fn login_finish(
    State(state): State<SharedState>,
    Json(req): Json<LoginFinishRequest>,
) -> Result<Json<LoginFinishResponse>> {
    let (_, pending) = state
        .pending_sessions
        .remove(&req.session_id)
        .ok_or_else(|| AppError::BadRequest("unknown or expired session_id".into()))?;

    let (mut session, username) = match pending {
        PendingSession::Login { session, username } => (session, username),
        _ => return Err(AppError::BadRequest("session_id is not a login session".into())),
    };

    let client_mac: [u8; 64] = B64
        .decode(&req.client_mac)
        .map_err(|_| AppError::BadRequest("invalid base64 for client_mac".into()))?
        .try_into()
        .map_err(|_| AppError::BadRequest("client_mac must be 64 bytes".into()))?;

    let ke3 = Ke3 { client_mac };

    let session_key = session
        .login_finish(&ke3)
        .map_err(|_| AppError::Unauthorized("authentication failed: wrong password".into()))?;

    let jti = Uuid::new_v4().to_string();
    let exp = (Utc::now() + chrono::Duration::hours(1)).timestamp() as usize;
    let claims = JwtClaims {
        sub: username.clone(),
        exp,
        aud: "access".into(),
        jti: jti.clone(),
    };

    let token = session_key
        .mint_jwt(&Header::default(), &claims)
        .map_err(|e| AppError::Internal(e))?;

    state.active_tokens.insert(
        jti,
        ActiveToken {
            username: username.clone(),
            session_key: session_key.0,
        },
    );

    tracing::info!("login successful for '{username}'");

    Ok(Json(LoginFinishResponse { token, username }))
}
