use axum::{Json, extract::State};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use opaque_framework::wire_structs::{RegistrationRecord, RegistrationRequest};
use uuid::Uuid;

use crate::{
    error::{AppError, Result},
    models::*,
    state::{PendingSession, SharedState, StoredRecord},
};

/// Begin OPAQUE registration (server step 1).
///
/// The client blinds its password using OPRF and sends the blinded element.
/// The server evaluates the OPRF and returns the result alongside its public key.
/// No password-derived information reaches the server.
#[utoipa::path(
    post,
    path = "/api/register/start",
    tag = "registration",
    request_body = RegisterStartRequest,
    responses(
        (status = 200, description = "OPRF evaluation returned", body = RegisterStartResponse),
        (status = 400, description = "Bad request", body = ErrorResponse),
        (status = 409, description = "Username already registered", body = ErrorResponse),
    )
)]
pub async fn register_start(
    State(state): State<SharedState>,
    Json(req): Json<RegisterStartRequest>,
) -> Result<Json<RegisterStartResponse>> {
    if state.user_records.contains_key(&req.username) {
        return Err(AppError::BadRequest(format!(
            "username '{}' is already registered",
            req.username
        )));
    }

    let blinded_bytes = B64
        .decode(&req.blinded_element)
        .map_err(|_| AppError::BadRequest("invalid base64 for blinded_element".into()))?;
    let blinded_array: [u8; 32] = blinded_bytes
        .try_into()
        .map_err(|_| AppError::BadRequest("blinded_element must be 32 bytes".into()))?;

    let oprf_request = RegistrationRequest {
        blinded_element: blinded_array,
    };

    let mut session = state.server.initiate_session(req.username.as_bytes().to_vec());
    let response = session
        .registration_start(&oprf_request)
        .map_err(|e| AppError::Internal(anyhow::anyhow!(e)))?;

    let session_id = Uuid::new_v4().to_string();
    state.pending_sessions.insert(
        session_id.clone(),
        PendingSession::Registration {
            session,
            username: req.username,
        },
    );

    Ok(Json(RegisterStartResponse {
        session_id,
        evaluated_element: B64.encode(response.evaluated_element),
        server_public_key: B64.encode(response.server_public_key),
    }))
}

/// Complete OPAQUE registration (server step 2).
///
/// The client sends its encrypted credential envelope (the RegistrationRecord).
/// The server stores it — it cannot recover the password from this record.
#[utoipa::path(
    post,
    path = "/api/register/finish",
    tag = "registration",
    request_body = RegisterFinishRequest,
    responses(
        (status = 200, description = "Registration complete", body = RegisterFinishResponse),
        (status = 400, description = "Bad request or invalid session", body = ErrorResponse),
    )
)]
pub async fn register_finish(
    State(state): State<SharedState>,
    Json(req): Json<RegisterFinishRequest>,
) -> Result<Json<RegisterFinishResponse>> {
    let (_, pending) = state
        .pending_sessions
        .remove(&req.session_id)
        .ok_or_else(|| AppError::BadRequest("unknown or expired session_id".into()))?;

    let (mut session, username) = match pending {
        PendingSession::Registration { session, username } => (session, username),
        _ => return Err(AppError::BadRequest("session_id is not a registration session".into())),
    };

    let client_public_key: [u8; 32] = B64
        .decode(&req.client_public_key)
        .map_err(|_| AppError::BadRequest("invalid base64 for client_public_key".into()))?
        .try_into()
        .map_err(|_| AppError::BadRequest("client_public_key must be 32 bytes".into()))?;

    let masking_key: [u8; 64] = B64
        .decode(&req.masking_key)
        .map_err(|_| AppError::BadRequest("invalid base64 for masking_key".into()))?
        .try_into()
        .map_err(|_| AppError::BadRequest("masking_key must be 64 bytes".into()))?;

    let envelope_nonce: [u8; 32] = B64
        .decode(&req.envelope_nonce)
        .map_err(|_| AppError::BadRequest("invalid base64 for envelope_nonce".into()))?
        .try_into()
        .map_err(|_| AppError::BadRequest("envelope_nonce must be 32 bytes".into()))?;

    let envelope_auth_tag: [u8; 64] = B64
        .decode(&req.envelope_auth_tag)
        .map_err(|_| AppError::BadRequest("invalid base64 for envelope_auth_tag".into()))?
        .try_into()
        .map_err(|_| AppError::BadRequest("envelope_auth_tag must be 64 bytes".into()))?;

    let record = RegistrationRecord {
        client_public_key,
        masking_key,
        envelope_nonce,
        envelope_auth_tag,
    };

    let stored = session
        .registration_finish(record)
        .map_err(|e| AppError::Internal(anyhow::anyhow!(e)))?;

    state.user_records.insert(
        username.clone(),
        StoredRecord {
            username: username.clone(),
            record: stored,
        },
    );

    tracing::info!("registered user '{username}'");

    Ok(Json(RegisterFinishResponse {
        success: true,
        message: format!("user '{username}' registered successfully"),
    }))
}
