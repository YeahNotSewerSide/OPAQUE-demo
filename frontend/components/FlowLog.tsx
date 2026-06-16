"use client";

export interface LogEntry {
  direction: "client→server" | "server→client" | "local" | "success" | "error";
  label: string;
  detail?: string;
}

const colors: Record<LogEntry["direction"], string> = {
  "client→server": "#7c6af7",
  "server→client": "#38bdf8",
  local: "#94a3b8",
  success: "#22c55e",
  error: "#f87171",
};

const icons: Record<LogEntry["direction"], string> = {
  "client→server": "→",
  "server→client": "←",
  local: "·",
  success: "✓",
  error: "✗",
};

export default function FlowLog({ entries }: { entries: LogEntry[] }) {
  if (entries.length === 0) return null;

  return (
    <div
      style={{
        background: "#0d0d14",
        border: "1px solid #1e1e2e",
        borderRadius: 8,
        padding: "16px",
        fontFamily: "'JetBrains Mono', monospace",
        fontSize: 12,
        lineHeight: 1.6,
      }}
    >
      <div style={{ color: "#6e6e8a", marginBottom: 10, fontSize: 11, textTransform: "uppercase", letterSpacing: "0.08em" }}>
        Protocol trace
      </div>
      {entries.map((e, i) => (
        <div key={i} style={{ display: "flex", gap: 10, marginBottom: 6 }}>
          <span style={{ color: colors[e.direction], minWidth: 16, textAlign: "center" }}>
            {icons[e.direction]}
          </span>
          <span style={{ color: "#94a3b8", minWidth: 110 }}>{e.label}</span>
          {e.detail && (
            <span style={{ color: "#555570", wordBreak: "break-all" }}>{e.detail}</span>
          )}
        </div>
      ))}
    </div>
  );
}
