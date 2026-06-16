"use client";

import { useState } from "react";
import FlowLog, { LogEntry } from "@/components/FlowLog";
import {
  registrationStart,
  registrationFinish,
  loginStart,
  loginFinish,
  toBase64,
  fromBase64,
} from "@/lib/opaque-client";
import { api, SERVER_IDENTITY } from "@/lib/api";
import type {
  RegisterStartRes,
  RegisterFinishRes,
  LoginStartRes,
  LoginFinishRes,
  ProtectedRes,
} from "@/lib/api";

type Tab = "register" | "login";

export default function Home() {
  const [tab, setTab] = useState<Tab>("register");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [token, setToken] = useState<string | null>(null);
  const [authedUser, setAuthedUser] = useState<string | null>(null);
  const [protectedMsg, setProtectedMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  function log(entry: LogEntry) {
    setLogs((prev) => [...prev, entry]);
  }

  function reset() {
    setLogs([]);
    setError(null);
    setProtectedMsg(null);
  }

  async function handleRegister() {
    if (!username || !password) return;
    setLoading(true);
    reset();
    try {
      log({ direction: "local", label: "oprf blind", detail: "password → blinded element" });
      const { blind, blindedElement } = registrationStart(password);

      log({ direction: "client→server", label: "register/start", detail: "blinded=" + toBase64(blindedElement).slice(0, 12) + "…" });
      const step1 = await api.post<RegisterStartRes>("/api/register/start", {
        username,
        blinded_element: toBase64(blindedElement),
      });

      log({ direction: "server→client", label: "register/start", detail: "evaluated=" + step1.evaluated_element.slice(0, 12) + "…" });
      log({ direction: "local", label: "oprf finalize", detail: "building credential envelope" });

      const { record } = registrationFinish(
        blind,
        fromBase64(step1.evaluated_element),
        fromBase64(step1.server_public_key),
        SERVER_IDENTITY,
        username
      );

      log({ direction: "client→server", label: "register/finish", detail: "sending RegistrationRecord" });
      const step2 = await api.post<RegisterFinishRes>("/api/register/finish", {
        session_id: step1.session_id,
        client_public_key: toBase64(record.clientPublicKey),
        masking_key: toBase64(record.maskingKey),
        envelope_nonce: toBase64(record.envelopeNonce),
        envelope_auth_tag: toBase64(record.envelopeAuthTag),
      });

      log({ direction: "success", label: "registered", detail: step2.message });
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg);
      log({ direction: "error", label: "failed", detail: msg });
    } finally {
      setLoading(false);
    }
  }

  async function handleLogin() {
    if (!username || !password) return;
    setLoading(true);
    reset();
    setToken(null);
    setAuthedUser(null);
    try {
      log({ direction: "local", label: "ke1 build", detail: "blind + ephemeral keypair" });
      const state = loginStart(password);

      log({ direction: "client→server", label: "login/start", detail: "ke1 blinded=" + toBase64(state.ke1.blindedElement).slice(0, 12) + "…" });
      const ke2Res = await api.post<LoginStartRes>("/api/login/start", {
        username,
        blinded_element: toBase64(state.ke1.blindedElement),
        client_nonce: toBase64(state.ke1.clientNonce),
        client_ephemeral_pk: toBase64(state.ke1.clientEphemeralPk),
      });

      log({ direction: "server→client", label: "login/start", detail: "ke2 server_mac=" + ke2Res.server_mac.slice(0, 12) + "…" });
      log({ direction: "local", label: "verify server", detail: "check server MAC + envelope" });

      const ke2 = {
        evaluatedElement: fromBase64(ke2Res.evaluated_element),
        envelopeNonce: fromBase64(ke2Res.envelope_nonce),
        envelopeAuthTag: fromBase64(ke2Res.envelope_auth_tag),
        serverPublicKey: fromBase64(ke2Res.server_public_key),
        serverNonce: fromBase64(ke2Res.server_nonce),
        serverEphemeralPk: fromBase64(ke2Res.server_ephemeral_pk),
        serverMac: fromBase64(ke2Res.server_mac),
      };

      const { clientMac } = loginFinish(state, ke2, SERVER_IDENTITY, username);

      log({ direction: "client→server", label: "login/finish", detail: "ke3 client_mac=" + toBase64(clientMac).slice(0, 12) + "…" });
      const result = await api.post<LoginFinishRes>("/api/login/finish", {
        session_id: ke2Res.session_id,
        client_mac: toBase64(clientMac),
      });

      setToken(result.token);
      setAuthedUser(result.username);
      log({ direction: "success", label: "authenticated", detail: "token issued for '" + result.username + "'" });
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg);
      log({ direction: "error", label: "failed", detail: msg });
    } finally {
      setLoading(false);
    }
  }

  async function handleProtected() {
    if (!token) return;
    setLoading(true);
    setProtectedMsg(null);
    try {
      const res = await api.get<ProtectedRes>("/api/protected", token);
      setProtectedMsg(res.message);
      log({ direction: "success", label: "protected", detail: res.message.slice(0, 60) + "…" });
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg);
      log({ direction: "error", label: "protected", detail: msg });
    } finally {
      setLoading(false);
    }
  }

  const inputStyle: React.CSSProperties = {
    width: "100%",
    background: "#0d0d14",
    border: "1px solid #1e1e2e",
    borderRadius: 6,
    padding: "10px 14px",
    color: "#e2e2f0",
    fontSize: 14,
    outline: "none",
  };

  return (
    <main style={{ minHeight: "100vh", display: "flex", flexDirection: "column", alignItems: "center", padding: "48px 16px" }}>
      <div style={{ maxWidth: 560, width: "100%" }}>
        <div style={{ marginBottom: 40, textAlign: "center" }}>
          <div style={{ display: "inline-flex", alignItems: "center", background: "rgba(124,106,247,0.1)", border: "1px solid rgba(124,106,247,0.2)", borderRadius: 20, padding: "4px 14px", fontSize: 12, color: "#7c6af7", marginBottom: 20, letterSpacing: "0.05em" }}>
            RFC 9807
          </div>
          <h1 style={{ fontSize: 32, fontWeight: 600, margin: "0 0 10px", letterSpacing: "-0.02em", color: "#e2e2f0" }}>
            OPAQUE PAKE
          </h1>
          <p style={{ color: "#6e6e8a", fontSize: 14, margin: 0, lineHeight: 1.6 }}>
            The server authenticates you without ever seeing your password.<br />
            Keys are derived via 3DH and never transmitted.
          </p>
        </div>

        <div style={{ background: "#12121a", border: "1px solid #1e1e2e", borderRadius: 12, overflow: "hidden" }}>
          <div style={{ display: "flex", borderBottom: "1px solid #1e1e2e" }}>
            {(["register", "login"] as Tab[]).map((t) => (
              <button
                key={t}
                onClick={() => { setTab(t); reset(); }}
                style={{
                  flex: 1, padding: "14px", background: "none", border: "none",
                  borderBottom: tab === t ? "2px solid #7c6af7" : "2px solid transparent",
                  color: tab === t ? "#e2e2f0" : "#6e6e8a",
                  fontSize: 14, fontWeight: 500, cursor: "pointer", textTransform: "capitalize",
                }}
              >
                {t}
              </button>
            ))}
          </div>

          <div style={{ padding: 24, display: "flex", flexDirection: "column", gap: 14 }}>
            <input style={inputStyle} placeholder="Username" value={username} onChange={(e) => setUsername(e.target.value)} />
            <input style={inputStyle} type="password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} />
            <button
              style={{ width: "100%", padding: "11px", borderRadius: 6, border: "none", cursor: loading ? "not-allowed" : "pointer", fontSize: 14, fontWeight: 600, opacity: loading ? 0.5 : 1, background: "#7c6af7", color: "#fff" }}
              disabled={loading || !username || !password}
              onClick={tab === "register" ? handleRegister : handleLogin}
            >
              {loading ? "Working…" : tab === "register" ? "Register" : "Log in"}
            </button>
          </div>
        </div>

        {logs.length > 0 && (
          <div style={{ marginTop: 20 }}>
            <FlowLog entries={logs} />
          </div>
        )}

        {error && (
          <div style={{ marginTop: 16, background: "rgba(248,113,113,0.08)", border: "1px solid rgba(248,113,113,0.2)", borderRadius: 8, padding: "12px 16px", color: "#f87171", fontSize: 13, fontFamily: "monospace" }}>
            {error}
          </div>
        )}

        {authedUser && token && (
          <div style={{ marginTop: 20, background: "#12121a", border: "1px solid #1e1e2e", borderRadius: 12, overflow: "hidden" }}>
            <div style={{ padding: "14px 20px", borderBottom: "1px solid #1e1e2e", display: "flex", alignItems: "center", gap: 10 }}>
              <span style={{ color: "#22c55e", fontSize: 18 }}>✓</span>
              <span style={{ fontWeight: 500, color: "#e2e2f0" }}>Authenticated as <code style={{ color: "#7c6af7" }}>{authedUser}</code></span>
            </div>
            <div style={{ padding: 20, display: "flex", flexDirection: "column", gap: 12 }}>
              <div>
                <div style={{ color: "#6e6e8a", fontSize: 11, textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: 6 }}>JWT token</div>
                <div style={{ fontFamily: "monospace", fontSize: 11, color: "#555570", wordBreak: "break-all", background: "#0d0d14", padding: "10px 12px", borderRadius: 6, border: "1px solid #1e1e2e" }}>
                  {token}
                </div>
              </div>
              <button
                style={{ width: "100%", padding: "11px", borderRadius: 6, border: "none", cursor: loading ? "not-allowed" : "pointer", fontSize: 14, fontWeight: 600, background: "#1e1e2e", color: "#94a3b8" }}
                onClick={handleProtected} disabled={loading}
              >
                Access protected resource
              </button>
              {protectedMsg && (
                <div style={{ background: "rgba(34,197,94,0.06)", border: "1px solid rgba(34,197,94,0.15)", borderRadius: 8, padding: "12px 16px", color: "#86efac", fontSize: 13, lineHeight: 1.6 }}>
                  {protectedMsg}
                </div>
              )}
            </div>
          </div>
        )}

        <div style={{ marginTop: 32, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
          {[
            { step: "1", title: "Register — blind", body: "Client blinds password using OPRF. Server never sees it." },
            { step: "2", title: "Register — envelope", body: "Client seals credentials in an envelope only it can open." },
            { step: "3", title: "Login — KE1/KE2", body: "3DH key exchange. Server re-evaluates OPRF, derives shared key." },
            { step: "4", title: "Login — KE3", body: "Client proves knowledge of password via MAC. Session key agreed." },
          ].map(({ step, title, body }) => (
            <div key={step} style={{ background: "#12121a", border: "1px solid #1e1e2e", borderRadius: 8, padding: 16 }}>
              <div style={{ color: "#7c6af7", fontSize: 11, fontFamily: "monospace", marginBottom: 6 }}>step {step}</div>
              <div style={{ fontWeight: 500, fontSize: 13, marginBottom: 4, color: "#e2e2f0" }}>{title}</div>
              <div style={{ color: "#6e6e8a", fontSize: 12, lineHeight: 1.5 }}>{body}</div>
            </div>
          ))}
        </div>

        <div style={{ marginTop: 24, textAlign: "center" }}>
          <a href="http://localhost:8080/swagger-ui" target="_blank" rel="noreferrer" style={{ color: "#6e6e8a", fontSize: 12, textDecoration: "none" }}>
            Swagger UI →
          </a>
        </div>
      </div>
    </main>
  );
}
