use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RegisterStartRequest {
    #[schema(example = "alice")]
    pub username: String,
    /// description = "Base64-encoded 32-byte blinded element"
    #[schema(example = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    pub blinded_element: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RegisterStartResponse {
    /// Opaque session token to pass to register_finish
    pub session_id: String,
    /// Base64-encoded 32-byte evaluated element
    pub evaluated_element: String,
    /// Base64-encoded 32-byte server public key
    pub server_public_key: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RegisterFinishRequest {
    pub session_id: String,
    /// Base64-encoded 32-byte client public key
    pub client_public_key: String,
    /// Base64-encoded 64-byte masking key
    pub masking_key: String,
    /// Base64-encoded 32-byte envelope nonce
    pub envelope_nonce: String,
    /// Base64-encoded 64-byte envelope auth tag
    pub envelope_auth_tag: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RegisterFinishResponse {
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LoginStartRequest {
    #[schema(example = "alice")]
    pub username: String,
    /// Base64-encoded 32-byte blinded element
    pub blinded_element: String,
    /// Base64-encoded 32-byte client nonce
    pub client_nonce: String,
    /// Base64-encoded 32-byte client ephemeral public key
    pub client_ephemeral_pk: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LoginStartResponse {
    pub session_id: String,
    /// Base64-encoded 32-byte evaluated element
    pub evaluated_element: String,
    /// Base64-encoded 32-byte envelope nonce
    pub envelope_nonce: String,
    /// Base64-encoded 64-byte envelope auth tag
    pub envelope_auth_tag: String,
    /// Base64-encoded 32-byte server static public key
    pub server_public_key: String,
    /// Base64-encoded 32-byte server nonce
    pub server_nonce: String,
    /// Base64-encoded 32-byte server ephemeral public key
    pub server_ephemeral_pk: String,
    /// Base64-encoded 64-byte server MAC
    pub server_mac: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LoginFinishRequest {
    pub session_id: String,
    /// Base64-encoded 64-byte client MAC
    pub client_mac: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LoginFinishResponse {
    pub token: String,
    pub username: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ProtectedResponse {
    pub message: String,
    pub username: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ErrorResponse {
    pub error: String,
}
