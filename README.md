# OPAQUE PAKE Demo

Full-stack demo of the [OPAQUE](https://www.rfc-editor.org/rfc/rfc9807) password-authenticated key exchange protocol. The server **never sees the plaintext password** at any point — not during registration, not during login.

## Architecture

```
frontend (Next.js 15)          backend (Axum)
─────────────────────          ──────────────
register/start  ──────────────►  OPRF evaluate
                ◄──────────────  evaluated element + server_pk
register/finish ──────────────►  store RegistrationRecord
                ◄──────────────  ok

login/start     ──────────────►  OPRF evaluate + KE2 (3DH)
                ◄──────────────  ke2 (server_mac + envelope)
[client verifies server MAC]
[client derives session key]
login/finish    ──────────────►  KE3 (client_mac)
                ◄──────────────  JWT signed with session key
```

## Stack

| Layer | Technology |
|-------|-----------|
| OPAQUE server | [YeahNotSewerSide/OPAQUE](https://github.com/YeahNotSewerSide/OPAQUE) |
| Backend | Axum 0.8, tokio, DashMap |
| API docs | utoipa + Swagger UI (`/swagger-ui`) |
| OPAQUE client | @noble/curves (ristretto255), @noble/hashes (HKDF, HMAC-SHA512) |
| Frontend | Next.js 15, TypeScript, React 19 |

## Running

### Backend

```bash
cd backend
cargo run
# → http://localhost:8080
# → http://localhost:8080/swagger-ui
```

### Frontend

```bash
cd frontend
npm install
npm run dev
# → http://localhost:3000
```

The frontend proxies `/api/*` to the backend via `next.config.ts`.

## API endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/register/start` | OPRF blind evaluation (reg step 1) |
| POST | `/api/register/finish` | Store RegistrationRecord (reg step 2) |
| POST | `/api/login/start` | KE1→KE2, 3DH begin (login step 1) |
| POST | `/api/login/finish` | KE3, verify client MAC, issue JWT (login step 2) |
| GET | `/api/protected` | JWT-protected resource |

All request/response bodies are JSON with binary fields as standard base64.

## Security notes

- Passwords are never sent to the server in any form
- The session key is derived via 3DH and never transmitted
- JWTs are signed with the OPAQUE session key; the server stores `(jti → session_key)` to verify
- `stretch()` in the library is currently identity — replace with Argon2id for production
- In-memory storage only — add a real database before deploying
# OPAQUE-demo
