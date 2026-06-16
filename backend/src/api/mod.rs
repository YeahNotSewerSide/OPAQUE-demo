pub mod login;
pub mod protected;
pub mod register;

use axum::{Router, routing::post, routing::get};
use crate::state::SharedState;

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/register/start", post(register::register_start))
        .route("/register/finish", post(register::register_finish))
        .route("/login/start", post(login::login_start))
        .route("/login/finish", post(login::login_finish))
        .route("/protected", get(protected::protected))
}
