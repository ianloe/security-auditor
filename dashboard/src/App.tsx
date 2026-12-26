import { useEffect, useState } from "react";

type Tab = "overview" | "coverage" | "findings" | "reports" | "ai";

interface OverviewData {
  risk_status_plain_english: string;
  open_by_severity: Record<string, number>;
  overdue_count: number;
  unscanned_assets: number;
  mttr_days: number;
  top_10_actions: Array<{
    id: string;
    title: string;
    severity: string;
    status: string;
    priority_score: number;
    priority_explanation: string;
  }>;
}

interface CoverageRow {
  asset_id: string;
  name: string;
  target: string;
  fragile_mode: string;
  coverage_state: string;
  last_scan_status: string | null;
  last_scanned_at: string | null;
}

interface FindingRow {
  id: string;
  asset_id: string;
  scan_type: string;
  title: string;
  severity: string;
  status: string;
  priority_score: number;
  priority_explanation: string;
  evidence: string | null;
  is_regression: boolean;
}

const SEVERITY_BADGE: Record<string, { icon: string; label: string; bg: string; fg: string }> = {
  critical: { icon: "[!!]", label: "CRITICAL", bg: "#fee2e2", fg: "#991b1b" },
  high: { icon: "[!]", label: "HIGH", bg: "#ffedd5", fg: "#9a3412" },
  medium: { icon: "[~]", label: "MEDIUM", bg: "#fef3c7", fg: "#92400e" },
  low: { icon: "[-]", label: "LOW", bg: "#e0f2fe", fg: "#075985" },
  info: { icon: "[i]", label: "INFO", bg: "#f1f5f9", fg: "#334155" },
};

function SeverityPill({ severity }: { severity: string }) {
  const cfg = SEVERITY_BADGE[severity.toLowerCase()] ?? SEVERITY_BADGE.info;
  return (
    <span
      style={{
        background: cfg.bg,
        color: cfg.fg,
        padding: "2px 8px",
        borderRadius: 4,
        fontWeight: 700,
        fontSize: 12,
        border: `1px solid ${cfg.fg}`,
      }}
    >
      {cfg.icon} {cfg.label}
    </span>
  );
}

export default function App() {
  const [token, setToken] = useState<string>(() => localStorage.getItem("auditor_token") || "");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [tab, setTab] = useState<Tab>("overview");
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [coverage, setCoverage] = useState<CoverageRow[]>([]);
  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<FindingRow | null>(null);
  const [statusMsg, setStatusMsg] = useState("");

  async function apiFetch(path: string, opts: RequestInit = {}) {
    const res = await fetch(path, {
      ...opts,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        ...(opts.headers || {}),
      },
    });
    if (!res.ok) throw new Error(await res.text());
    return res.json();
  }

  useEffect(() => {
    if (!token) return;
    Promise.all([
      apiFetch("/api/v1/dashboard/overview").then(setOverview),
      apiFetch("/api/v1/dashboard/coverage").then(setCoverage),
      apiFetch("/api/v1/findings").then(setFindings),
    ]).catch((err) => setStatusMsg(String(err)));
  }, [token]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setStatusMsg("");
    const res = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password, mfa_code: mfaCode || null }),
    });
    if (!res.ok) {
      setStatusMsg("Login failed");
      return;
    }
    const data = await res.json();
    localStorage.setItem("auditor_token", data.access_token);
    setToken(data.access_token);
  }

  async function triggerRetest(findingId: string) {
    const scan = await apiFetch(`/api/v1/findings/${findingId}/retest`, { method: "POST" });
    setStatusMsg(`Re-test queued (Scan ID: ${scan.id})`);
  }

  async function generatePdf(reportType: string) {
    const rep = await apiFetch("/api/v1/reports/generate", {
      method: "POST",
      body: JSON.stringify({ report_type: reportType }),
    });
    setStatusMsg(`Generated ${reportType} A4 PDF (SHA-256: ${rep.sha256_hash.slice(0, 16)}...)`);
    window.open(`/api/v1/reports/${rep.id}/download`, "_blank");
  }

  if (!token) {
    return (
      <div style={{ maxWidth: 380, margin: "80px auto", background: "#fff", padding: 24, borderRadius: 8, boxShadow: "0 1px 4px rgba(0,0,0,0.1)" }}>
        <h1 style={{ marginTop: 0 }}>Internal Security Auditor</h1>
        <form onSubmit={handleLogin} style={{ display: "grid", gap: 12 }}>
          <input placeholder="Username" value={username} onChange={(e) => setUsername(e.target.value)} required />
          <input type="password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          <input placeholder="MFA Code (if enabled)" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} />
          <button type="submit">Sign In</button>
          {statusMsg && <p style={{ color: "#991b1b" }}>{statusMsg}</p>}
        </form>
      </div>
    );
  }

  return (
    <div style={{ maxWidth: 1120, margin: "0 auto", padding: 24 }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 20 }}>
        <h1 style={{ margin: 0 }}>Internal Security Auditor</h1>
        <button onClick={() => { localStorage.removeItem("auditor_token"); setToken(""); }}>Sign Out</button>
      </header>

      <nav style={{ display: "flex", gap: 8, marginBottom: 20 }}>
        {(["overview", "coverage", "findings", "reports", "ai"] as Tab[]).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            style={{ fontWeight: tab === t ? 700 : 400, padding: "8px 14px" }}
          >
            {t.toUpperCase()}
          </button>
        ))}
      </nav>

      {statusMsg && <div style={{ padding: 10, background: "#e0f2fe", marginBottom: 16 }}>{statusMsg}</div>}

      {tab === "overview" && overview && (
        <section>
          <div style={{ background: "#fff", padding: 16, borderRadius: 8, marginBottom: 16 }}>
            <h2 style={{ marginTop: 0 }}>Overall Risk Posture</h2>
            <p style={{ fontSize: 18, fontWeight: 600 }}>{overview.risk_status_plain_english}</p>
            <div style={{ display: "flex", gap: 16, flexWrap: "wrap" }}>
              {Object.entries(overview.open_by_severity).map(([sev, count]) => (
                <div key={sev}><SeverityPill severity={sev} /> <strong>{count}</strong></div>
              ))}
              <div>Overdue: <strong>{overview.overdue_count}</strong></div>
              <div>Unscanned Assets: <strong>{overview.unscanned_assets}</strong></div>
              <div>MTTR: <strong>{overview.mttr_days} days</strong></div>
            </div>
          </div>

          <h3>Top 10 Priority Actions</h3>
          <table width="100%" cellPadding={8} style={{ background: "#fff", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ background: "#1e293b", color: "#fff", textAlign: "left" }}>
                <th>Title</th><th>Severity</th><th>Status</th><th>Score</th><th>Why Ranked Here</th>
              </tr>
            </thead>
            <tbody>
              {overview.top_10_actions.map((a) => (
                <tr key={a.id} style={{ borderBottom: "1px solid #e2e8f0" }}>
                  <td>{a.title}</td>
                  <td><SeverityPill severity={a.severity} /></td>
                  <td>{a.status}</td>
                  <td>{a.priority_score}</td>
                  <td style={{ fontSize: 12 }}>{a.priority_explanation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {tab === "coverage" && (
        <section>
          <h2>Asset Scan Coverage</h2>
          <table width="100%" cellPadding={8} style={{ background: "#fff", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ background: "#1e293b", color: "#fff", textAlign: "left" }}>
                <th>Asset</th><th>Target</th><th>Fragile Mode</th><th>Coverage State</th><th>Last Scan</th>
              </tr>
            </thead>
            <tbody>
              {coverage.map((c) => (
                <tr key={c.asset_id} style={{ borderBottom: "1px solid #e2e8f0" }}>
                  <td>{c.name}</td><td>{c.target}</td><td>{c.fragile_mode}</td>
                  <td><strong>{c.coverage_state}</strong></td>
                  <td>{c.last_scanned_at || "Never"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {tab === "findings" && (
        <section>
          <h2>Findings</h2>
          {selectedFinding && (
            <div style={{ background: "#fff", padding: 16, borderRadius: 8, marginBottom: 16, border: "1px solid #cbd5e1" }}>
              <h3>{selectedFinding.title} <SeverityPill severity={selectedFinding.severity} /></h3>
              <p><strong>Why it matters:</strong> {selectedFinding.priority_explanation}</p>
              <p><strong>Evidence:</strong> <code>{selectedFinding.evidence || "N/A"}</code></p>
              <button onClick={() => triggerRetest(selectedFinding.id)}>Re-test</button>{" "}
              <button onClick={() => setSelectedFinding(null)}>Close</button>
            </div>
          )}
          <table width="100%" cellPadding={8} style={{ background: "#fff", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ background: "#1e293b", color: "#fff", textAlign: "left" }}>
                <th>Title</th><th>Tool</th><th>Severity</th><th>Status</th><th>Action</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id} style={{ borderBottom: "1px solid #e2e8f0" }}>
                  <td><button onClick={() => setSelectedFinding(f)} style={{ background: "none", border: "none", color: "#0369a1", cursor: "pointer" }}>{f.title}</button></td>
                  <td>{f.scan_type}</td>
                  <td><SeverityPill severity={f.severity} /></td>
                  <td>{f.status}{f.is_regression ? " (REGRESSION)" : ""}</td>
                  <td><button onClick={() => triggerRetest(f.id)}>Re-test</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {tab === "reports" && (
        <section style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
          <button onClick={() => generatePdf("executive")}>Download Executive Summary (A4 PDF)</button>
          <button onClick={() => generatePdf("technical")}>Download Technical Report (A4 PDF)</button>
          <button onClick={() => generatePdf("system_owner")}>Download System Owner Report (A4 PDF)</button>
          <button onClick={() => generatePdf("fix_progress")}>Download Fix Progress Report (A4 PDF)</button>
        </section>
      )}

      {tab === "ai" && (
        <section style={{ background: "#fff", padding: 16, borderRadius: 8 }}>
          <h2>Multi-Model AI Gateway Administration</h2>
          <p>Managed via <code>/api/v1/ai/providers</code>, <code>/api/v1/ai/routes/*</code>, and <code>/api/v1/ai/usage</code>. External providers remain disabled until explicit administrator approval.</p>
        </section>
      )}
    </div>
  );
}
