use std::sync::Arc;

use dashmap::DashMap;
use opaque_framework::{NH, server::Server, wire_structs::RegistrationRecord};
use rand::Rng as _;

pub type SharedState = Arc<AppState>;

pub struct AppState {
    pub server: Server,
    pub user_records: DashMap<String, StoredRecord>,
    pub pending_sessions: DashMap<String, PendingSession>,
    pub active_tokens: DashMap<String, ActiveToken>,
}

pub struct StoredRecord {
    pub username: String,
    pub record: RegistrationRecord,
}

pub struct ActiveToken {
    pub username: String,
    pub session_key: [u8; NH],
}

pub enum PendingSession {
    Registration {
        session: opaque_framework::server::OpaqueSession,
        username: String,
    },
    Login {
        session: opaque_framework::server::OpaqueSession,
        username: String,
    },
}

impl AppState {
    pub fn new() -> Self {
        let mut rng = rand::rng();
        let mut oprf_seed = [0u8; NH];
        rng.fill(&mut oprf_seed);
        let mut key_seed = [0u8; NH];
        rng.fill(&mut key_seed);

        let server = Server::new(b"opaque-demo.localhost".to_vec(), oprf_seed, key_seed);

        Self {
            server,
            user_records: DashMap::new(),
            pending_sessions: DashMap::new(),
            active_tokens: DashMap::new(),
        }
    }
}
