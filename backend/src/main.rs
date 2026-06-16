mod api;
mod error;
mod models;
mod state;

use std::sync::Arc;

use axum::{Router, http::Method};
use tower_http::{
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::state::AppState;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "OPAQUE PAKE Demo",
        description = "Password-Authenticated Key Exchange (OPAQUE) authentication API. \
            Registration requires two round-trips; login requires three. \
            The server never sees the plaintext password at any point.",
        version = "0.1.0"
    ),
    paths(
        api::register::register_start,
        api::register::register_finish,
        api::login::login_start,
        api::login::login_finish,
        api::protected::protected,
    ),
    components(schemas(
        models::RegisterStartRequest,
        models::RegisterStartResponse,
        models::RegisterFinishRequest,
        models::RegisterFinishResponse,
        models::LoginStartRequest,
        models::LoginStartResponse,
        models::LoginFinishRequest,
        models::LoginFinishResponse,
        models::ProtectedResponse,
        models::ErrorResponse,
    )),
    tags(
        (name = "registration", description = "OPAQUE registration flow (2 steps)"),
        (name = "login", description = "OPAQUE login / AKE flow (2 steps)"),
        (name = "protected", description = "JWT-protected resource"),
    )
)]
struct ApiDoc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let state = Arc::new(AppState::new());

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers(Any);

    let app = Router::new()
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()))
        .nest("/api", api::router())
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    tracing::info!("listening on {}", listener.local_addr()?);
    tracing::info!("swagger UI: http://localhost:8080/swagger-ui");
    axum::serve(listener, app).await?;

    Ok(())
}
