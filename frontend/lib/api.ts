const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8080";
const SERVER_IDENTITY = "opaque-demo.localhost";

export interface RegisterStartReq { username: string; blinded_element: string }
export interface RegisterStartRes { session_id: string; evaluated_element: string; server_public_key: string }
export interface RegisterFinishReq { session_id: string; client_public_key: string; masking_key: string; envelope_nonce: string; envelope_auth_tag: string }
export interface RegisterFinishRes { success: boolean; message: string }
export interface LoginStartReq { username: string; blinded_element: string; client_nonce: string; client_ephemeral_pk: string }
export interface LoginStartRes { session_id: string; evaluated_element: string; envelope_nonce: string; envelope_auth_tag: string; server_public_key: string; server_nonce: string; server_ephemeral_pk: string; server_mac: string }
export interface LoginFinishReq { session_id: string; client_mac: string }
export interface LoginFinishRes { token: string; username: string }
export interface ProtectedRes { message: string; username: string }

async function post<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? `HTTP ${res.status}`);
  return data as T;
}

async function get<T>(path: string, token?: string): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? `HTTP ${res.status}`);
  return data as T;
}

export { API_BASE, SERVER_IDENTITY };
export const api = { post, get };
