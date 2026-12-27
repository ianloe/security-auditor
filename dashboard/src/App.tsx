import { useEffect, useState } from "react";

type Tab = "overview" | "scans" | "coverage" | "findings" | "reports" | "ai";

interface UserMe {
  id: string;
  username: string;
  email: string;
  role: string;
}

interface AssetRow {
  id: string;
  name: string;
  target: string;
  owner_id: string;
  criticality: string;
  fragile_mode: string;
}

interface ScopeRow {
  id: string;
  asset_id: string;
  auth_reference: string;
  allowed_scan_types: string[];
  expires_at: string;
  active: boolean;
}

interface ScanRow {
  id: string;
  asset_id: string;
  scan_type: string;
  status: string;
  created_at: string;
  findings_count: number | null;
  defectdojo_test_id: number | null;
  error_message: string | null;
  report_output?: string | null;
}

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

interface CoverageTestStatus {
  scan_type: string;
  can_run: boolean;
  compatible: boolean;
  in_scope: boolean;
  reason: string | null;
  status: string;
  last_run_at: string | null;
  findings_count: number | null;
}

interface CoverageRow {
  asset_id: string;
  name: string;
  target: string;
  fragile_mode: string;
  coverage_state: string;
  completed_tests: number;
  applicable_tests: number;
  tests: CoverageTestStatus[];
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

interface AIProviderRow {
  id: string;
  name: string;
  provider_type: string;
  base_url?: string | null;
  approved_data_class: string;
  enabled: boolean;
  admin_approved: boolean;
  budget_usd: number;
  spent_usd: number;
  models_cache?: string[] | null;
}

interface AITaskRouteRow {
  task_name: string;
  model_chain: Array<{ provider_id: string; model: string }>;
  requires_tool_calling: boolean;
  requires_structured_output: boolean;
}

const PROVIDER_DEFAULTS: Record<string, { baseUrl: string; dataClass: string; placeholderModels: string }> = {
  ollama: { baseUrl: "http://ollama:11434/v1", dataClass: "local_only", placeholderModels: "qwen2.5:14b, llama3.1:8b" },
  vllm: { baseUrl: "http://vllm:8000/v1", dataClass: "local_only", placeholderModels: "Qwen/Qwen2.5-14B-Instruct" },
  openai: { baseUrl: "https://api.openai.com/v1", dataClass: "redacted", placeholderModels: "gpt-4o, gpt-4o-mini" },
  anthropic: { baseUrl: "https://api.anthropic.com/v1", dataClass: "redacted", placeholderModels: "claude-3-7-sonnet-latest" },
  gemini: { baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai", dataClass: "redacted", placeholderModels: "gemini-2.5-flash, gemini-2.5-pro" },
  deepseek: { baseUrl: "https://api.deepseek.com/v1", dataClass: "redacted", placeholderModels: "deepseek-chat, deepseek-reasoner" },
  openrouter: { baseUrl: "https://openrouter.ai/api/v1", dataClass: "redacted", placeholderModels: "anthropic/claude-3.7-sonnet" },
  glm: { baseUrl: "https://open.bigmodel.cn/api/paas/v4", dataClass: "redacted", placeholderModels: "glm-4-plus" },
  kimi: { baseUrl: "https://api.moonshot.cn/v1", dataClass: "redacted", placeholderModels: "moonshot-v1-32k" },
  agnes_ai: { baseUrl: "https://apihub.agnes-ai.com/v1", dataClass: "redacted", placeholderModels: "agnes-default" },
  custom: { baseUrl: "", dataClass: "local_only", placeholderModels: "custom-model" },
};

interface ScannerMeta {
  title: string;
  category: string;
  layman: string;
  intrusive?: boolean;
}

const SCANNER_CATALOG: Record<string, ScannerMeta> = {
  nmap: {
    title: "Open Ports & Network Services",
    category: "Network",
    layman: "Finds which network doors (ports) are open on a server or device and identifies what software is listening on them.",
  },
  nuclei: {
    title: "Known Vulnerabilities & Misconfigurations",
    category: "Web & Network",
    layman: "Tests websites, APIs, and servers against thousands of known security flaws, exposed admin panels, and common misconfigurations.",
  },
  testssl: {
    title: "HTTPS & Encryption Certificates",
    category: "Encryption",
    layman: "Checks whether website encryption (TLS/SSL) is properly configured, using strong ciphers and valid, non-expired certificates.",
  },
  zap: {
    title: "Web App Passive Check (Safe)",
    category: "Web App",
    layman: "Safely inspects web pages and API responses for missing security headers, cookie issues, and obvious leaks without sending attack payloads.",
  },
  zap_active: {
    title: "Web App Active Attack Test",
    category: "Web App",
    layman: "Actively probes web forms and APIs for serious flaws like SQL injection and cross-site scripting (XSS). Requires intrusive approval.",
    intrusive: true,
  },
  lynis: {
    title: "Linux Server Hardening (SSH)",
    category: "Host & OS",
    layman: "Logs into a Linux server over SSH and audits OS settings, user permissions, firewall rules, and patch levels against security benchmarks.",
  },
  trivy: {
    title: "Containers, Filesystems & IaC",
    category: "Supply Chain",
    layman: "Scans container images, folders, and infrastructure-as-code files for known vulnerable software packages and insecure configurations.",
  },
  semgrep: {
    title: "Source Code Security Review",
    category: "Code",
    layman: "Reads application source code to catch insecure coding patterns, injection risks, and logic bugs before deployment.",
  },
  betterleaks: {
    title: "Exposed Passwords & API Keys",
    category: "Secrets",
    layman: "Hunts through repositories and files for accidentally committed passwords, tokens, private keys, and credentials.",
  },
  osv: {
    title: "Open-Source Dependency Vulnerabilities",
    category: "Supply Chain",
    layman: "Checks third-party libraries and package lockfiles against the Open Source Vulnerabilities database for known CVEs.",
  },
  prowler: {
    title: "Cloud & Kubernetes Security",
    category: "Cloud",
    layman: "Audits AWS, Azure, GCP, or Kubernetes accounts against CIS security benchmarks and cloud misconfiguration best practices.",
  },
  openvas: {
    title: "Deep Network Vulnerability Scan",
    category: "Network",
    layman: "Runs a comprehensive Greenbone OpenVAS assessment across network services, OS patches, and protocols for known CVEs.",
  },
};

const ALL_SCANNERS = Object.keys(SCANNER_CATALOG);

const SEVERITY_BADGE: Record<string, { icon: string; label: string; bg: string; fg: string }> = {
  critical: { icon: "[!!]", label: "CRITICAL", bg: "rgba(239,68,68,0.18)", fg: "#fca5a5" },
  high: { icon: "[!]", label: "HIGH", bg: "rgba(249,115,22,0.18)", fg: "#fdba74" },
  medium: { icon: "[~]", label: "MEDIUM", bg: "rgba(245,158,11,0.18)", fg: "#fcd34d" },
  low: { icon: "[-]", label: "LOW", bg: "rgba(56,189,248,0.18)", fg: "#7dd3fc" },
  info: { icon: "[i]", label: "INFO", bg: "rgba(148,163,184,0.18)", fg: "#cbd5e1" },
};

function SeverityPill({ severity }: { severity: string }) {
  const cfg = SEVERITY_BADGE[severity.toLowerCase()] ?? SEVERITY_BADGE.info;
  return (
    <span
      style={{
        background: cfg.bg,
        color: cfg.fg,
        padding: "3px 8px",
        borderRadius: 6,
        fontWeight: 700,
        fontSize: 11,
        border: `1px solid ${cfg.fg}`,
        whiteSpace: "nowrap",
      }}
    >
      {cfg.icon} {cfg.label}
    </span>
  );
}

export default function App() {
  const [token, setToken] = useState<string>(() => localStorage.getItem("auditor_token") || "");
  const [me, setMe] = useState<UserMe | null>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [tab, setTab] = useState<Tab>("overview");

  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [coverage, setCoverage] = useState<CoverageRow[]>([]);
  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [assets, setAssets] = useState<AssetRow[]>([]);
  const [scopes, setScopes] = useState<ScopeRow[]>([]);
  const [scans, setScans] = useState<ScanRow[]>([]);
  const [providers, setProviders] = useState<AIProviderRow[]>([]);

  const [selectedFinding, setSelectedFinding] = useState<FindingRow | null>(null);
  const [selectedScan, setSelectedScan] = useState<ScanRow | null>(null);
  const [sevFilter, setSevFilter] = useState("all");
  const [assetFilter, setAssetFilter] = useState("all");
  const [toast, setToast] = useState<{ msg: string; isError?: boolean } | null>(null);

  useEffect(() => {
    setToast(null);
  }, [tab]);

  useEffect(() => {
    if (!toast || toast.isError) return;
    const t = setTimeout(() => setToast(null), 5000);
    return () => clearTimeout(t);
  }, [toast]);

  // Forms for Scans & Scope
  const [assetName, setAssetName] = useState("");
  const [assetTarget, setAssetTarget] = useState("");
  const [assetCrit, setAssetCrit] = useState("medium");
  const [assetFragile, setAssetFragile] = useState("normal");

  const [scopeAssetId, setScopeAssetId] = useState("");
  const [scopeAuthRef, setScopeAuthRef] = useState("CHG-2026-001");
  const [scopeScanners, setScopeScanners] = useState<string[]>(["nmap", "nuclei", "testssl", "zap"]);
  const [scopeDays, setScopeDays] = useState(30);

  const [scanAssetId, setScanAssetId] = useState("");
  const [scanType, setScanType] = useState("nmap");
  const [scanIntrusive, setScanIntrusive] = useState(false);

  // AI redaction preview
  const [redactInput, setRedactInput] = useState("Host db01.internal.local (10.0.1.5) leaked AKIAIOSFODNN7EXAMPLE");
  const [redactOutput, setRedactOutput] = useState("");
  const [routes, setRoutes] = useState<AITaskRouteRow[]>([]);

  // Add LLM provider form
  const [provName, setProvName] = useState("");
  const [provType, setProvType] = useState("ollama");
  const [provBaseUrl, setProvBaseUrl] = useState(PROVIDER_DEFAULTS.ollama.baseUrl);
  const [provApiKey, setProvApiKey] = useState("");
  const [provModels, setProvModels] = useState(PROVIDER_DEFAULTS.ollama.placeholderModels);
  const [provDataClass, setProvDataClass] = useState("local_only");
  const [provRegion, setProvRegion] = useState("local");
  const [provBudget, setProvBudget] = useState(25);
  const [provTimeout, setProvTimeout] = useState(60);
  const [provRpm, setProvRpm] = useState(30);

  // PentAGI LLM route form (task_name = "ai_testing")
  const [pentagiProviderId, setPentagiProviderId] = useState("");
  const [pentagiModel, setPentagiModel] = useState("");
  const [pentagiFallbackProviderId, setPentagiFallbackProviderId] = useState("");
  const [pentagiFallbackModel, setPentagiFallbackModel] = useState("");
  const [pentagiToolCalling, setPentagiToolCalling] = useState(true);
  const [pentagiStructured, setPentagiStructured] = useState(true);

  async function apiFetch(path: string, opts: RequestInit = {}) {
    const res = await fetch(path, {
      ...opts,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        ...(opts.headers || {}),
      },
    });
    if (!res.ok) {
      let detail = await res.text();
      try {
        detail = JSON.parse(detail).detail || detail;
      } catch {
        /* keep raw */
      }
      throw new Error(detail);
    }
    return res.json();
  }

  async function refreshAll() {
    if (!token) return;
    try {
      const [u, ov, cov, fnd, ast, scp, scn] = await Promise.all([
        apiFetch("/api/v1/auth/me"),
        apiFetch("/api/v1/dashboard/overview"),
        apiFetch("/api/v1/dashboard/coverage"),
        apiFetch("/api/v1/findings"),
        apiFetch("/api/v1/assets"),
        apiFetch("/api/v1/scopes"),
        apiFetch("/api/v1/scans"),
      ]);
      setMe(u);
      setOverview(ov);
      setCoverage(cov);
      setFindings(fnd);
      setAssets(ast);
      setScopes(scp);
      setScans(scn);
      if (ast.length > 0 && !scopeAssetId) setScopeAssetId(ast[0].id);
      if (ast.length > 0 && !scanAssetId) setScanAssetId(ast[0].id);
      if (u.role === "administrator" || u.role === "auditor") {
        apiFetch("/api/v1/ai/providers")
          .then((list: AIProviderRow[]) => {
            setProviders(list);
            if (list.length > 0 && !pentagiProviderId) {
              setPentagiProviderId(list[0].id);
              if (list[0].models_cache?.length) setPentagiModel(list[0].models_cache[0]);
            }
          })
          .catch(() => {});
        apiFetch("/api/v1/ai/routes")
          .then((rlist: AITaskRouteRow[]) => {
            setRoutes(rlist);
            const pentagiRoute = rlist.find((r) => r.task_name === "ai_testing");
            if (pentagiRoute && pentagiRoute.model_chain.length > 0) {
              setPentagiProviderId(pentagiRoute.model_chain[0].provider_id);
              setPentagiModel(pentagiRoute.model_chain[0].model);
              if (pentagiRoute.model_chain[1]) {
                setPentagiFallbackProviderId(pentagiRoute.model_chain[1].provider_id);
                setPentagiFallbackModel(pentagiRoute.model_chain[1].model);
              }
              setPentagiToolCalling(pentagiRoute.requires_tool_calling);
              setPentagiStructured(pentagiRoute.requires_structured_output);
            }
          })
          .catch(() => {});
      }
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  useEffect(() => {
    refreshAll();
  }, [token]);

  useEffect(() => {
    if (!token) return;
    const hasActive = scans.some((s) => s.status === "queued" || s.status === "running");
    if (!hasActive) return;
    const timer = setInterval(() => {
      Promise.all([
        apiFetch("/api/v1/scans").then(setScans),
        apiFetch("/api/v1/dashboard/coverage").then(setCoverage),
        apiFetch("/api/v1/dashboard/overview").then(setOverview),
        apiFetch("/api/v1/findings").then(setFindings),
      ]).catch(() => {});
    }, 3000);
    return () => clearInterval(timer);
  }, [token, scans]);

  useEffect(() => {
    if (!token || !selectedScan) return;
    if (selectedScan.status !== "running" && selectedScan.status !== "queued") return;
    const timer = setInterval(() => {
      apiFetch(`/api/v1/scans/${selectedScan.id}`).then(setSelectedScan).catch(() => {});
    }, 3000);
    return () => clearInterval(timer);
  }, [token, selectedScan?.id, selectedScan?.status]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setToast(null);
    const res = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password, mfa_code: mfaCode || null }),
    });
    if (!res.ok) {
      setToast({ msg: "Invalid username, password, or MFA code", isError: true });
      return;
    }
    const data = await res.json();
    localStorage.setItem("auditor_token", data.access_token);
    setToken(data.access_token);
  }

  async function handleCreateAsset(e: React.FormEvent) {
    e.preventDefault();
    if (!me) return;
    try {
      const created = await apiFetch("/api/v1/assets", {
        method: "POST",
        body: JSON.stringify({
          name: assetName,
          target: assetTarget,
          owner_id: me.id,
          criticality: assetCrit,
          fragile_mode: assetFragile,
        }),
      });
      setAssetName("");
      setAssetTarget("");
      setScopeAssetId(created.id);
      setScanAssetId(created.id);
      setToast({ msg: `Asset "${created.name}" registered.` });
      await refreshAll();
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function handleCreateScope(e: React.FormEvent) {
    e.preventDefault();
    if (!me || !scopeAssetId) return;
    try {
      const expires = new Date(Date.now() + scopeDays * 86400 * 1000).toISOString();
      await apiFetch("/api/v1/scopes", {
        method: "POST",
        body: JSON.stringify({
          asset_id: scopeAssetId,
          owner_id: me.id,
          auth_reference: scopeAuthRef,
          allowed_scan_types: scopeScanners,
          expires_at: expires,
        }),
      });
      setToast({ msg: `Scope approved (${scopeAuthRef}).` });
      await refreshAll();
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function handleLaunchScan(e: React.FormEvent) {
    e.preventDefault();
    if (!scanAssetId) return;
    try {
      const scan = await apiFetch("/api/v1/scans", {
        method: "POST",
        body: JSON.stringify({
          asset_id: scanAssetId,
          scan_type: scanType,
          intrusive_approved: scanIntrusive,
        }),
      });
      setToast({ msg: `Scan queued (${scan.scan_type}, ID: ${scan.id.slice(0, 8)}).` });
      await refreshAll();
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function handleViewScanResult(scanId: string) {
    try {
      const detail = await apiFetch(`/api/v1/scans/${scanId}`);
      setSelectedScan(detail);
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function handleRemoveScan(scanId: string) {
    try {
      await apiFetch(`/api/v1/scans/${scanId}`, { method: "DELETE" });
      if (selectedScan?.id === scanId) setSelectedScan(null);
      setToast({ msg: `Scan job ${scanId.slice(0, 8)} removed.` });
      await refreshAll();
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function handleGlobalStop() {
    try {
      const res = await apiFetch("/api/v1/system/stop", { method: "POST" });
      setToast({ msg: `GLOBAL STOP activated (${res.stopped_scans} active scan(s) halted).`, isError: true });
      await refreshAll();
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function handleResume() {
    try {
      await apiFetch("/api/v1/system/resume", { method: "POST" });
      setToast({ msg: "System resumed — scans permitted." });
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function triggerRetest(findingId: string) {
    try {
      const scan = await apiFetch(`/api/v1/findings/${findingId}/retest`, { method: "POST" });
      setToast({ msg: `Re-test queued (Scan ID: ${scan.id.slice(0, 8)})` });
      await refreshAll();
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function updateFindingStatus(findingId: string, status: string) {
    try {
      await apiFetch(`/api/v1/findings/${findingId}/status`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      });
      setToast({ msg: `Finding status updated to "${status}".` });
      await refreshAll();
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function generatePdf(reportType: string) {
    try {
      const rep = await apiFetch("/api/v1/reports/generate", {
        method: "POST",
        body: JSON.stringify({ report_type: reportType }),
      });
      setToast({ msg: `Generated ${reportType} A4 PDF (SHA-256: ${rep.sha256_hash.slice(0, 16)}...)` });
      const dl = await fetch(`/api/v1/reports/${rep.id}/download`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const blob = await dl.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `tactics-audit-${reportType}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function handleRedactPreview() {
    try {
      const res = await apiFetch("/api/v1/ai/redact-preview", {
        method: "POST",
        body: JSON.stringify({ text: redactInput }),
      });
      setRedactOutput(res.redacted_text);
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  function handleProviderTypeChange(nextType: string) {
    setProvType(nextType);
    const def = PROVIDER_DEFAULTS[nextType] || PROVIDER_DEFAULTS.custom;
    setProvBaseUrl(def.baseUrl);
    setProvDataClass(def.dataClass);
    setProvModels(def.placeholderModels);
    setProvRegion(def.dataClass === "local_only" ? "local" : "external");
  }

  async function handleCreateProvider(e: React.FormEvent) {
    e.preventDefault();
    try {
      const models = provModels
        .split(",")
        .map((m) => m.trim())
        .filter(Boolean);
      const created: AIProviderRow = await apiFetch("/api/v1/ai/providers", {
        method: "POST",
        body: JSON.stringify({
          name: provName,
          provider_type: provType,
          base_url: provBaseUrl || null,
          api_key: provApiKey || null,
          models,
          approved_data_class: provDataClass,
          hosting_region: provRegion,
          budget_usd: Number(provBudget),
          rate_limit_rpm: Number(provRpm),
          timeout_sec: Number(provTimeout),
        }),
      });
      setProvName("");
      setProvApiKey("");
      if (!pentagiProviderId) {
        setPentagiProviderId(created.id);
        if (models.length > 0) setPentagiModel(models[0]);
      }
      setToast({
        msg: created.admin_approved
          ? `LLM provider "${created.name}" added and enabled.`
          : `External provider "${created.name}" added (click Approve to enable).`,
      });
      await refreshAll();
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function handleApproveProvider(id: string) {
    try {
      await apiFetch(`/api/v1/ai/providers/${id}/approve`, { method: "POST" });
      setToast({ msg: "External LLM provider approved and enabled." });
      await refreshAll();
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function handleToggleProvider(id: string) {
    try {
      const res: AIProviderRow = await apiFetch(`/api/v1/ai/providers/${id}/toggle`, { method: "POST" });
      setToast({ msg: `Provider "${res.name}" ${res.enabled ? "enabled" : "disabled"}.` });
      await refreshAll();
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function handleTestProvider(id: string) {
    try {
      const res = await apiFetch(`/api/v1/ai/providers/${id}/test`, { method: "POST" });
      if (res.ok) {
        setToast({ msg: `Connection OK (${res.models?.length || 0} model(s) discovered).` });
        await refreshAll();
      } else {
        setToast({ msg: `Provider test failed: ${res.detail || "unreachable"}`, isError: true });
      }
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  async function handleSavePentagiLLM(e: React.FormEvent) {
    e.preventDefault();
    if (!pentagiProviderId || !pentagiModel.trim()) {
      setToast({ msg: "Select a provider and model for PentAGI.", isError: true });
      return;
    }
    const chain = [{ provider_id: pentagiProviderId, model: pentagiModel.trim() }];
    if (pentagiFallbackProviderId && pentagiFallbackModel.trim()) {
      chain.push({ provider_id: pentagiFallbackProviderId, model: pentagiFallbackModel.trim() });
    }
    try {
      await apiFetch("/api/v1/ai/routes/ai_testing", {
        method: "PUT",
        body: JSON.stringify({
          model_chain: chain,
          requires_tool_calling: pentagiToolCalling,
          requires_structured_output: pentagiStructured,
        }),
      });
      setToast({ msg: "PentAGI LLM configuration saved." });
      await refreshAll();
    } catch (err) {
      setToast({ msg: String(err), isError: true });
    }
  }

  function toggleScannerInScope(s: string) {
    setScopeScanners((prev) => (prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]));
  }

  if (!token) {
    return (
      <div className="login-wrap">
        <div className="login-card">
          <div style={{ textAlign: "center", marginBottom: 24 }}>
            <img
              src="/logo.jpg"
              alt="Tactics Solutions Logo"
              style={{ width: 96, height: 96, borderRadius: 16, border: "2px solid rgba(245,158,11,0.5)", marginBottom: 12 }}
            />
            <div className="brand-sub">Tactics Solutions</div>
            <h1 style={{ fontSize: 20, margin: "6px 0 0" }}>Internal Security Auditor</h1>
          </div>
          <form onSubmit={handleLogin} style={{ display: "grid", gap: 12 }}>
            <input placeholder="Username" value={username} onChange={(e) => setUsername(e.target.value)} required />
            <input type="password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            <input placeholder="MFA Code (optional)" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} />
            <button type="submit" className="btn" style={{ marginTop: 4 }}>Sign In</button>
            {toast && <div className="toast error">{toast.msg}</div>}
          </form>
        </div>
      </div>
    );
  }

  const assetById = new Map(assets.map((a) => [a.id, a]));
  const visibleFindings = findings.filter((f) => {
    if (sevFilter !== "all" && f.severity.toLowerCase() !== sevFilter) return false;
    if (assetFilter !== "all" && f.asset_id !== assetFilter) return false;
    return true;
  });

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <img src="/logo.jpg" alt="Tactics Solutions Logo" />
          <div>
            <div className="brand-sub">Tactics Solutions</div>
            <div className="brand-title">Internal Security Auditor</div>
          </div>
        </div>

        <nav className="nav">
          {(
            [
              ["overview", "Overview"],
              ["scans", "Scans & Scope"],
              ["coverage", "Asset Coverage"],
              ["findings", "Findings & Fixes"],
              ["reports", "A4 PDF Reports"],
              ["ai", "AI Gateway & PentAGI"],
            ] as Array<[Tab, string]>
          ).map(([key, label]) => (
            <button key={key} className={`nav-btn ${tab === key ? "active" : ""}`} onClick={() => setTab(key)}>
              {label}
            </button>
          ))}
        </nav>

        <div style={{ borderTop: "1px solid var(--border)", paddingTop: 14, fontSize: 12, color: "var(--muted)" }}>
          <div>Signed in as <strong style={{ color: "var(--text)" }}>{me?.username || "..."}</strong></div>
          <div style={{ marginBottom: 10 }}>Role: <span style={{ color: "var(--gold)" }}>{me?.role}</span></div>
          <div style={{ display: "flex", gap: 8 }}>
            <a href={`https://${window.location.hostname}:8443/`} target="_blank" rel="noreferrer" className="btn btn-secondary" style={{ textDecoration: "none", textAlign: "center", flex: 1 }}>
              DefectDojo
            </a>
            <button className="btn btn-secondary" onClick={() => { localStorage.removeItem("auditor_token"); setToken(""); }}>
              Sign Out
            </button>
          </div>
        </div>
      </aside>

      <main className="main">
        <div className="topbar">
          <div>
            <h1 style={{ margin: 0, fontSize: 22 }}>Tactics Solutions Internal Security Auditor</h1>
            <div style={{ color: "var(--muted)", fontSize: 13 }}>
              Self-hosted, scope-enforced vulnerability orchestration &amp; verification
            </div>
          </div>
          <div style={{ display: "flex", gap: 10 }}>
            <button className="btn btn-secondary" onClick={refreshAll}>Refresh</button>
            <button className="btn btn-gold" onClick={() => setTab("scans")}>+ Start Scan</button>
            <button className="btn btn-danger" onClick={handleGlobalStop}>GLOBAL STOP</button>
          </div>
        </div>

        {toast && (
          <div className={`toast ${toast.isError ? "error" : ""}`} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
            <span>{toast.msg}</span>
            <button
              type="button"
              onClick={() => setToast(null)}
              aria-label="Dismiss message"
              style={{ background: "transparent", border: "none", color: "inherit", cursor: "pointer", fontSize: 16, lineHeight: 1, padding: "0 4px" }}
            >
              ×
            </button>
          </div>
        )}

        {tab === "overview" && overview && (
          <section>
            <div className="card" style={{ borderLeft: "4px solid var(--gold)" }}>
              <div className="kpi-label">Executive Risk Posture</div>
              <div style={{ fontSize: 18, fontWeight: 600, marginTop: 6 }}>{overview.risk_status_plain_english}</div>
              <div style={{ display: "flex", gap: 12, flexWrap: "wrap", marginTop: 14 }}>
                {Object.entries(overview.open_by_severity).map(([sev, count]) => (
                  <div key={sev} style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <SeverityPill severity={sev} /> <strong>{count}</strong>
                  </div>
                ))}
              </div>
            </div>

            <div className="grid-4">
              <div className="card">
                <div className="kpi-label">Open Findings</div>
                <div className="kpi-val">{Object.values(overview.open_by_severity).reduce((a, b) => a + b, 0)}</div>
              </div>
              <div className="card">
                <div className="kpi-label">Overdue Items</div>
                <div className="kpi-val" style={{ color: overview.overdue_count > 0 ? "#fca5a5" : "var(--success)" }}>
                  {overview.overdue_count}
                </div>
              </div>
              <div className="card">
                <div className="kpi-label">Unscanned Assets</div>
                <div className="kpi-val" style={{ color: overview.unscanned_assets > 0 ? "var(--gold)" : "var(--success)" }}>
                  {overview.unscanned_assets}
                </div>
              </div>
              <div className="card">
                <div className="kpi-label">Mean Time to Remediate</div>
                <div className="kpi-val">{overview.mttr_days}d</div>
              </div>
            </div>

            <div className="card">
              <h3 style={{ marginTop: 0 }}>Top 10 Priority Actions</h3>
              <table>
                <thead>
                  <tr><th>Title</th><th>Severity</th><th>Status</th><th>Score</th><th>Why Ranked Here</th></tr>
                </thead>
                <tbody>
                  {overview.top_10_actions.length === 0 ? (
                    <tr><td colSpan={5} style={{ color: "var(--muted)" }}>No open findings yet. Register an asset, approve scope, and launch a scan.</td></tr>
                  ) : (
                    overview.top_10_actions.map((a) => (
                      <tr key={a.id}>
                        <td>{a.title}</td>
                        <td><SeverityPill severity={a.severity} /></td>
                        <td>{a.status}</td>
                        <td><strong>{a.priority_score}</strong></td>
                        <td style={{ color: "var(--muted)", fontSize: 12 }}>{a.priority_explanation}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === "scans" && (
          <section>
            <div className="grid-2">
              <form className="card" onSubmit={handleCreateAsset} style={{ display: "grid", gap: 10 }}>
                <h3 style={{ margin: 0 }}>1. Register Asset</h3>
                <input placeholder="Asset Name (e.g. Internal Web Portal)" value={assetName} onChange={(e) => setAssetName(e.target.value)} required />
                <input placeholder="Target (IP, CIDR, hostname, or URL)" value={assetTarget} onChange={(e) => setAssetTarget(e.target.value)} required />
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                  <select value={assetCrit} onChange={(e) => setAssetCrit(e.target.value)}>
                    <option value="critical">Criticality: Critical</option>
                    <option value="high">Criticality: High</option>
                    <option value="medium">Criticality: Medium</option>
                    <option value="low">Criticality: Low</option>
                  </select>
                  <select value={assetFragile} onChange={(e) => setAssetFragile(e.target.value)}>
                    <option value="normal">Normal System</option>
                    <option value="discovery_only">Fragile: Discovery Only</option>
                    <option value="excluded">Fragile: Excluded</option>
                  </select>
                </div>
                <button type="submit" className="btn">Register Asset</button>
              </form>

              <form className="card" onSubmit={handleCreateScope} style={{ display: "grid", gap: 10 }}>
                <h3 style={{ margin: 0 }}>2. Approve Scope</h3>
                <select value={scopeAssetId} onChange={(e) => setScopeAssetId(e.target.value)} required>
                  <option value="">-- Select Asset --</option>
                  {assets.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.target})</option>)}
                </select>
                <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 10 }}>
                  <input placeholder="Authorisation Ref (e.g. CHG-1001)" value={scopeAuthRef} onChange={(e) => setScopeAuthRef(e.target.value)} required />
                  <input type="number" min={1} max={365} value={scopeDays} onChange={(e) => setScopeDays(Number(e.target.value))} title="Valid Days" />
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))", gap: 6, fontSize: 12 }}>
                  {ALL_SCANNERS.map((s) => {
                    const meta = SCANNER_CATALOG[s];
                    return (
                      <label key={s} title={meta.layman} style={{ display: "flex", alignItems: "flex-start", gap: 6, cursor: "pointer", padding: "4px 6px", borderRadius: 6, background: scopeScanners.includes(s) ? "rgba(56,189,248,0.08)" : "transparent" }}>
                        <input type="checkbox" style={{ width: "auto", marginTop: 2 }} checked={scopeScanners.includes(s)} onChange={() => toggleScannerInScope(s)} />
                        <span>
                          <strong>{meta.title}</strong>{" "}
                          <span style={{ color: "var(--muted)" }}>({s})</span>
                        </span>
                      </label>
                    );
                  })}
                </div>
                <button type="submit" className="btn">Approve Scope</button>
              </form>
            </div>

            <form className="card" onSubmit={handleLaunchScan} style={{ display: "grid", gap: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
                <h3 style={{ margin: 0 }}>3. Start Security Scan</h3>
                <button type="button" className="btn btn-secondary" onClick={handleResume}>Resume System (Clear Global Stop)</button>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "2fr 1.5fr auto auto", gap: 12, alignItems: "center" }}>
                <select value={scanAssetId} onChange={(e) => setScanAssetId(e.target.value)} required>
                  <option value="">-- Select Approved Asset --</option>
                  {assets.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.target})</option>)}
                </select>
                <select value={scanType} onChange={(e) => setScanType(e.target.value)}>
                  {ALL_SCANNERS.map((s) => (
                    <option key={s} value={s}>{SCANNER_CATALOG[s].title} ({s})</option>
                  ))}
                </select>
                <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, whiteSpace: "nowrap" }}>
                  <input type="checkbox" style={{ width: "auto" }} checked={scanIntrusive} onChange={(e) => setScanIntrusive(e.target.checked)} />
                  Intrusive Approved
                </label>
                <button type="submit" className="btn btn-gold">Launch Scan</button>
              </div>
              {SCANNER_CATALOG[scanType] && (
                <div style={{ padding: "10px 12px", borderRadius: 8, background: "var(--bg)", border: "1px solid var(--border)", fontSize: 13, display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                  <div>
                    <strong style={{ color: "var(--accent)" }}>What this test checks:</strong>{" "}
                    <span>{SCANNER_CATALOG[scanType].layman}</span>
                  </div>
                  <span style={{ fontSize: 11, padding: "2px 8px", borderRadius: 999, background: SCANNER_CATALOG[scanType].intrusive ? "rgba(239,68,68,0.18)" : "rgba(16,185,129,0.16)", color: SCANNER_CATALOG[scanType].intrusive ? "#fca5a5" : "#6ee7b7", whiteSpace: "nowrap" }}>
                    {SCANNER_CATALOG[scanType].intrusive ? "Intrusive (requires approval)" : "Non-intrusive"}
                  </span>
                </div>
              )}
            </form>

            <div className="card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", marginBottom: 12, flexWrap: "wrap", gap: 8 }}>
                <h3 style={{ margin: 0 }}>What Each Security Test Checks (Plain-English Guide)</h3>
                <span style={{ fontSize: 12, color: "var(--muted)" }}>{ALL_SCANNERS.length} available tests</span>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))", gap: 12 }}>
                {ALL_SCANNERS.map((s) => {
                  const meta = SCANNER_CATALOG[s];
                  return (
                    <div key={s} style={{ padding: 12, borderRadius: 8, background: "var(--bg)", border: "1px solid var(--border)", display: "grid", gap: 6 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <strong style={{ fontSize: 13 }}>{meta.title}</strong>
                        <span style={{ fontSize: 11, color: "var(--gold)", fontWeight: 600 }}>{meta.category}</span>
                      </div>
                      <p style={{ margin: 0, fontSize: 12, color: "var(--muted)", lineHeight: 1.45 }}>{meta.layman}</p>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 11, marginTop: 2 }}>
                        <code>{s}</code>
                        <span style={{ color: meta.intrusive ? "#fca5a5" : "#6ee7b7" }}>
                          {meta.intrusive ? "Intrusive" : "Safe / Passive"}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {selectedScan && (
              <div className="card" style={{ borderColor: "var(--accent)" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
                  <h3 style={{ margin: 0 }}>
                    Scan Results: <code>{selectedScan.id.slice(0, 8)}</code> ({selectedScan.scan_type})
                  </h3>
                  <div style={{ display: "flex", gap: 8 }}>
                    {selectedScan.defectdojo_test_id && (
                      <a href={`https://${window.location.hostname}:8443/test/${selectedScan.defectdojo_test_id}`} target="_blank" rel="noreferrer" className="btn btn-gold" style={{ textDecoration: "none" }}>
                        Open in DefectDojo
                      </a>
                    )}
                    <button className="btn btn-secondary" onClick={() => setSelectedScan(null)}>Close</button>
                  </div>
                </div>
                <div style={{ display: "flex", gap: 16, fontSize: 13, color: "var(--muted)", marginBottom: 10 }}>
                  <span>Status: <strong style={{ color: "var(--text)" }}>{selectedScan.status}</strong></span>
                  <span>Findings: <strong style={{ color: "var(--text)" }}>{selectedScan.findings_count ?? 0}</strong></span>
                  <span>DefectDojo Test ID: <strong style={{ color: "var(--text)" }}>{selectedScan.defectdojo_test_id ?? "-"}</strong></span>
                </div>
                {selectedScan.error_message && <div className="toast error">{selectedScan.error_message}</div>}
                <pre style={{ background: "var(--bg)", padding: 14, borderRadius: 8, border: "1px solid var(--border)", overflowX: "auto", maxHeight: 360, fontSize: 12 }}>
                  {selectedScan.report_output || "No report output stored yet (scan is still queued/running or produced no output)."}
                </pre>
              </div>
            )}

            <div className="card">
              <h3 style={{ marginTop: 0 }}>Scan Runs ({scans.length}) &amp; Active Scopes ({scopes.filter((s) => s.active).length})</h3>
              <table>
                <thead>
                  <tr><th>Scan ID</th><th>Scanner</th><th>Status</th><th>Findings</th><th>Created</th><th>Error</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {scans.length === 0 ? (
                    <tr><td colSpan={7} style={{ color: "var(--muted)" }}>No scan runs yet.</td></tr>
                  ) : (
                    scans.map((s) => (
                      <tr key={s.id}>
                        <td><code>{s.id.slice(0, 8)}</code></td>
                        <td>
                          <strong>{SCANNER_CATALOG[s.scan_type]?.title || s.scan_type}</strong>
                          <div style={{ fontSize: 11, color: "var(--muted)" }}><code>{s.scan_type}</code></div>
                        </td>
                        <td>{s.status}</td>
                        <td>{s.findings_count ?? "-"}</td>
                        <td>{new Date(s.created_at).toLocaleString()}</td>
                        <td style={{ color: "#fca5a5" }}>{s.error_message || "-"}</td>
                        <td style={{ display: "flex", gap: 6 }}>
                          <button className="btn btn-secondary" onClick={() => handleViewScanResult(s.id)}>View Results</button>
                          <button className="btn btn-danger" onClick={() => handleRemoveScan(s.id)}>
                            {s.status === "running" ? "Stop" : "Remove"}
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === "coverage" && (
          <section className="card">
            <h2 style={{ marginTop: 0 }}>Asset Scan Coverage</h2>
            <p style={{ color: "var(--muted)", fontSize: 13 }}>
              Shows every applicable test for each asset. Assets are only marked complete when all applicable tests have finished; tests that cannot run on a host are greyed out.
            </p>
            <div style={{ display: "grid", gap: 14 }}>
              {coverage.map((c) => {
                const stateLabel =
                  c.coverage_state === "scanned"
                    ? `Complete (${c.completed_tests}/${c.applicable_tests})`
                    : c.coverage_state === "partial"
                      ? `Incomplete (${c.completed_tests}/${c.applicable_tests})`
                      : c.coverage_state === "never_scanned"
                        ? `Never Scanned (0/${c.applicable_tests})`
                        : `Failed / Incomplete (${c.completed_tests}/${c.applicable_tests})`;
                const stateColor =
                  c.coverage_state === "scanned"
                    ? "var(--success)"
                    : c.coverage_state === "partial"
                      ? "var(--gold)"
                      : "#fca5a5";
                const runnable = (c.tests || []).filter((t) => t.can_run);
                const disabled = (c.tests || []).filter((t) => !t.can_run);

                return (
                  <div key={c.asset_id} style={{ padding: 14, borderRadius: 10, background: "var(--bg)", border: "1px solid var(--border)", display: "grid", gap: 10 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                        <strong style={{ fontSize: 15 }}>{c.name}</strong>
                        <code>{c.target}</code>
                        <span style={{ fontSize: 11, color: "var(--muted)", padding: "2px 8px", borderRadius: 999, border: "1px solid var(--border)" }}>
                          {c.fragile_mode}
                        </span>
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: 14, fontSize: 12 }}>
                        <strong style={{ color: stateColor }}>{stateLabel}</strong>
                        <span style={{ color: "var(--muted)" }}>
                          Last scan: {c.last_scanned_at ? new Date(c.last_scanned_at).toLocaleString() : "Never"}
                        </span>
                      </div>
                    </div>

                    <div>
                      <div style={{ fontSize: 11, color: "var(--muted)", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.04em" }}>
                        Tests that can run on this host ({runnable.length})
                      </div>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                        {runnable.length === 0 ? (
                          <span style={{ fontSize: 12, color: "var(--muted)" }}>No eligible tests in scope for this host.</span>
                        ) : (
                          runnable.map((t) => {
                            const meta = SCANNER_CATALOG[t.scan_type];
                            const isDone = t.status === "completed";
                            const isActive = t.status === "running" || t.status === "queued";
                            const isFail = t.status === "failed" || t.status === "stopped";
                            const bg = isDone
                              ? "rgba(16,185,129,0.14)"
                              : isActive
                                ? "rgba(56,189,248,0.14)"
                                : isFail
                                  ? "rgba(239,68,68,0.14)"
                                  : "rgba(245,158,11,0.08)";
                            const border = isDone
                              ? "rgba(16,185,129,0.4)"
                              : isActive
                                ? "rgba(56,189,248,0.4)"
                                : isFail
                                  ? "rgba(239,68,68,0.4)"
                                  : "rgba(245,158,11,0.35)";
                            const fg = isDone ? "#6ee7b7" : isActive ? "#7dd3fc" : isFail ? "#fca5a5" : "#fcd34d";
                            const statusText = isDone
                              ? `Ran${t.findings_count !== null ? ` (${t.findings_count})` : ""}`
                              : t.status === "not_run"
                                ? "Not run"
                                : t.status;
                            return (
                              <span
                                key={t.scan_type}
                                title={`${meta?.title || t.scan_type}: ${meta?.layman || ""}`}
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: 6,
                                  padding: "5px 10px",
                                  borderRadius: 8,
                                  fontSize: 12,
                                  background: bg,
                                  border: `1px solid ${border}`,
                                  color: "var(--text)",
                                }}
                              >
                                <strong>{meta?.title || t.scan_type}</strong>
                                <span style={{ color: fg, fontSize: 11, fontWeight: 600 }}>• {statusText}</span>
                              </span>
                            );
                          })
                        )}
                      </div>
                    </div>

                    {disabled.length > 0 && (
                      <div>
                        <div style={{ fontSize: 11, color: "var(--muted)", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.04em" }}>
                          Not applicable / cannot run on this host ({disabled.length})
                        </div>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                          {disabled.map((t) => {
                            const meta = SCANNER_CATALOG[t.scan_type];
                            return (
                              <span
                                key={t.scan_type}
                                title={t.reason || "Cannot run on this host"}
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: 5,
                                  padding: "4px 8px",
                                  borderRadius: 6,
                                  fontSize: 11,
                                  background: "rgba(148,163,184,0.06)",
                                  border: "1px solid var(--border)",
                                  color: "var(--muted)",
                                  opacity: 0.45,
                                }}
                              >
                                {meta?.title || t.scan_type}
                                {t.reason ? ` (${t.reason})` : ""}
                              </span>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {tab === "findings" && (
          <section>
            {selectedFinding && (
              <div className="card" style={{ borderColor: "var(--accent)" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <h3 style={{ margin: 0 }}>{selectedFinding.title} <SeverityPill severity={selectedFinding.severity} /></h3>
                  <button className="btn btn-secondary" onClick={() => setSelectedFinding(null)}>Close</button>
                </div>
                <p style={{ marginBottom: 6 }}>
                  <strong>Asset:</strong>{" "}
                  {(() => {
                    const a = assetById.get(selectedFinding.asset_id);
                    return a ? (
                      <>
                        {a.name} (<code>{a.target}</code>)
                      </>
                    ) : (
                      <code>{selectedFinding.asset_id}</code>
                    );
                  })()}
                  {" · "}
                  <strong>Test:</strong> {SCANNER_CATALOG[selectedFinding.scan_type]?.title || selectedFinding.scan_type} (<code>{selectedFinding.scan_type}</code>)
                </p>
                <p><strong>Why it matters (Priority {selectedFinding.priority_score}):</strong> {selectedFinding.priority_explanation}</p>
                <p><strong>Redacted Evidence:</strong> <code>{selectedFinding.evidence || "N/A"}</code></p>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <button className="btn btn-gold" onClick={() => triggerRetest(selectedFinding.id)}>Re-test Finding</button>
                  <button className="btn btn-secondary" onClick={() => updateFindingStatus(selectedFinding.id, "in_progress")}>Mark In Progress</button>
                  <button className="btn btn-secondary" onClick={() => updateFindingStatus(selectedFinding.id, "fixed_awaiting_verification")}>Mark Fixed (Awaiting Verification)</button>
                </div>
              </div>
            )}

            <div className="card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14, flexWrap: "wrap", gap: 10 }}>
                <h2 style={{ margin: 0 }}>Findings ({visibleFindings.length})</h2>
                <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                  <select style={{ width: 220 }} value={assetFilter} onChange={(e) => setAssetFilter(e.target.value)}>
                    <option value="all">All Assets</option>
                    {assets.map((a) => (
                      <option key={a.id} value={a.id}>{a.name} ({a.target})</option>
                    ))}
                  </select>
                  <select style={{ width: 180 }} value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
                    <option value="all">All Severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="info">Info</option>
                  </select>
                </div>
              </div>
              <table>
                <thead>
                  <tr><th>Title</th><th>Asset</th><th>Tool</th><th>Severity</th><th>Status</th><th>Priority</th><th>Action</th></tr>
                </thead>
                <tbody>
                  {visibleFindings.map((f) => {
                    const asset = assetById.get(f.asset_id);
                    return (
                      <tr key={f.id}>
                        <td>
                          <button onClick={() => setSelectedFinding(f)} style={{ background: "none", border: "none", color: "var(--accent)", cursor: "pointer", padding: 0, textAlign: "left" }}>
                            {f.title}
                          </button>
                        </td>
                        <td>
                          {asset ? (
                            <>
                              <strong>{asset.name}</strong>
                              <div style={{ fontSize: 11, color: "var(--muted)" }}><code>{asset.target}</code></div>
                            </>
                          ) : (
                            <code>{f.asset_id.slice(0, 8)}</code>
                          )}
                        </td>
                        <td>{f.scan_type}</td>
                        <td><SeverityPill severity={f.severity} /></td>
                        <td>{f.status}{f.is_regression ? " (REGRESSION)" : ""}</td>
                        <td>{f.priority_score}</td>
                        <td><button className="btn btn-secondary" onClick={() => triggerRetest(f.id)}>Re-test</button></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === "reports" && (
          <section className="grid-2">
            {[
              ["executive", "Executive Summary (2–3 pages)", "Posture, trend, key risks, and decisions needed."],
              ["technical", "Technical Report", "Detailed findings with redacted evidence and remediation steps."],
              ["system_owner", "System Owner Report", "Scoped to one owner's open and overdue items."],
              ["fix_progress", "Fix Progress Report", "Closed, reopened, overdue, and risk-accepted items."],
            ].map(([type, title, desc]) => (
              <div key={type} className="card">
                <h3 style={{ marginTop: 0 }}>{title}</h3>
                <p style={{ color: "var(--muted)", fontSize: 13 }}>{desc}</p>
                <button className="btn" onClick={() => generatePdf(type)}>Generate &amp; Download A4 PDF</button>
              </div>
            ))}
          </section>
        )}

        {tab === "ai" && (
          <section style={{ display: "grid", gap: 16 }}>
            <form className="card" onSubmit={handleSavePentagiLLM} style={{ display: "grid", gap: 12, borderColor: "var(--accent)" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                <div>
                  <h3 style={{ margin: 0 }}>PentAGI Autonomous Testing — LLM Configuration</h3>
                  <p style={{ margin: "4px 0 0", color: "var(--muted)", fontSize: 13 }}>
                    Choose which LLM provider and model PentAGI uses (<code>ai_testing</code> route). Defaults to locally hosted models; external APIs require admin approval and data redaction.
                  </p>
                </div>
                {(() => {
                  const activeRoute = routes.find((r) => r.task_name === "ai_testing");
                  const primary = activeRoute?.model_chain?.[0];
                  const prov = providers.find((p) => p.id === primary?.provider_id);
                  return primary ? (
                    <span style={{ fontSize: 12, padding: "4px 10px", borderRadius: 999, background: "rgba(16,185,129,0.16)", color: "#6ee7b7" }}>
                      Active: {prov?.name || primary.provider_id.slice(0, 8)} / {primary.model}
                    </span>
                  ) : (
                    <span style={{ fontSize: 12, padding: "4px 10px", borderRadius: 999, background: "rgba(245,158,11,0.16)", color: "#fcd34d" }}>
                      Not configured yet
                    </span>
                  );
                })()}
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                <div style={{ display: "grid", gap: 6 }}>
                  <label style={{ fontSize: 12, color: "var(--muted)" }}>Primary LLM Provider</label>
                  <select
                    value={pentagiProviderId}
                    onChange={(e) => {
                      const id = e.target.value;
                      setPentagiProviderId(id);
                      const p = providers.find((x) => x.id === id);
                      if (p?.models_cache?.length) setPentagiModel(p.models_cache[0]);
                    }}
                    required
                  >
                    <option value="">-- Select Provider --</option>
                    {providers.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.provider_type} — {p.approved_data_class}{p.enabled ? "" : ", disabled"})
                      </option>
                    ))}
                  </select>
                </div>
                <div style={{ display: "grid", gap: 6 }}>
                  <label style={{ fontSize: 12, color: "var(--muted)" }}>Primary Model Name</label>
                  <input
                    list="pentagi-primary-models"
                    placeholder="e.g. qwen2.5:14b or gpt-4o"
                    value={pentagiModel}
                    onChange={(e) => setPentagiModel(e.target.value)}
                    required
                  />
                  <datalist id="pentagi-primary-models">
                    {(providers.find((p) => p.id === pentagiProviderId)?.models_cache || []).map((m) => (
                      <option key={m} value={m} />
                    ))}
                  </datalist>
                </div>

                <div style={{ display: "grid", gap: 6 }}>
                  <label style={{ fontSize: 12, color: "var(--muted)" }}>Fallback Provider (optional)</label>
                  <select
                    value={pentagiFallbackProviderId}
                    onChange={(e) => {
                      const id = e.target.value;
                      setPentagiFallbackProviderId(id);
                      const p = providers.find((x) => x.id === id);
                      if (p?.models_cache?.length) setPentagiFallbackModel(p.models_cache[0]);
                    }}
                  >
                    <option value="">-- None --</option>
                    {providers.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.provider_type} — {p.approved_data_class})
                      </option>
                    ))}
                  </select>
                </div>
                <div style={{ display: "grid", gap: 6 }}>
                  <label style={{ fontSize: 12, color: "var(--muted)" }}>Fallback Model (optional)</label>
                  <input
                    list="pentagi-fallback-models"
                    placeholder="Optional fallback model"
                    value={pentagiFallbackModel}
                    onChange={(e) => setPentagiFallbackModel(e.target.value)}
                  />
                  <datalist id="pentagi-fallback-models">
                    {(providers.find((p) => p.id === pentagiFallbackProviderId)?.models_cache || []).map((m) => (
                      <option key={m} value={m} />
                    ))}
                  </datalist>
                </div>
              </div>

              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
                <div style={{ display: "flex", gap: 16, fontSize: 12 }}>
                  <label style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <input type="checkbox" style={{ width: "auto" }} checked={pentagiToolCalling} onChange={(e) => setPentagiToolCalling(e.target.checked)} />
                    Requires Tool Calling
                  </label>
                  <label style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <input type="checkbox" style={{ width: "auto" }} checked={pentagiStructured} onChange={(e) => setPentagiStructured(e.target.checked)} />
                    Requires Structured Output
                  </label>
                </div>
                <button type="submit" className="btn btn-gold">Save PentAGI LLM Config</button>
              </div>
            </form>

            <form className="card" onSubmit={handleCreateProvider} style={{ display: "grid", gap: 12 }}>
              <h3 style={{ margin: 0 }}>Add LLM Provider</h3>
              <p style={{ margin: 0, color: "var(--muted)", fontSize: 13 }}>
                API keys are encrypted at rest and never displayed again after saving. External providers stay disabled until approved by an administrator.
              </p>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10 }}>
                <input placeholder="Display Name (e.g. Local Ollama)" value={provName} onChange={(e) => setProvName(e.target.value)} required />
                <select value={provType} onChange={(e) => handleProviderTypeChange(e.target.value)}>
                  <option value="ollama">Ollama (Local)</option>
                  <option value="vllm">vLLM (Local)</option>
                  <option value="openai">OpenAI</option>
                  <option value="anthropic">Anthropic</option>
                  <option value="gemini">Google Gemini</option>
                  <option value="deepseek">DeepSeek</option>
                  <option value="openrouter">OpenRouter</option>
                  <option value="glm">GLM (Z.ai)</option>
                  <option value="kimi">Kimi (Moonshot AI)</option>
                  <option value="agnes_ai">Agnes AI</option>
                  <option value="custom">Custom OpenAI/Anthropic-compatible</option>
                </select>
                <select value={provDataClass} onChange={(e) => setProvDataClass(e.target.value)}>
                  <option value="local_only">Data Class: Local Only</option>
                  <option value="redacted">Data Class: Redacted External</option>
                  <option value="approved_external">Data Class: Approved External</option>
                </select>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1.4fr 1fr", gap: 10 }}>
                <input placeholder="Base URL (e.g. http://ollama:11434/v1)" value={provBaseUrl} onChange={(e) => setProvBaseUrl(e.target.value)} />
                <input type="password" placeholder="API Key (optional for local Ollama/vLLM)" value={provApiKey} onChange={(e) => setProvApiKey(e.target.value)} />
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr 1fr 1fr", gap: 10 }}>
                <input placeholder="Models (comma-separated)" value={provModels} onChange={(e) => setProvModels(e.target.value)} />
                <input type="number" min={0} step="1" value={provBudget} onChange={(e) => setProvBudget(Number(e.target.value))} title="Monthly Budget (USD)" placeholder="Budget USD" />
                <input type="number" min={1} max={1000} value={provRpm} onChange={(e) => setProvRpm(Number(e.target.value))} title="Rate Limit (RPM)" placeholder="RPM" />
                <input type="number" min={5} max={300} value={provTimeout} onChange={(e) => setProvTimeout(Number(e.target.value))} title="Timeout (sec)" placeholder="Timeout (s)" />
              </div>
              <div>
                <button type="submit" className="btn">Add LLM Provider</button>
              </div>
            </form>

            <div className="card">
              <h3 style={{ marginTop: 0 }}>Configured LLM Providers (LiteLLM Proxy — Internal Only)</h3>
              <table>
                <thead>
                  <tr><th>Provider</th><th>Type</th><th>Models</th><th>Data Class</th><th>Approved</th><th>Enabled</th><th>Spend / Budget</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {providers.length === 0 ? (
                    <tr><td colSpan={8} style={{ color: "var(--muted)" }}>No LLM providers configured yet. Add one above (e.g. Local Ollama or OpenAI).</td></tr>
                  ) : (
                    providers.map((p) => (
                      <tr key={p.id}>
                        <td>
                          <strong>{p.name}</strong>
                          {p.base_url && <div style={{ fontSize: 11, color: "var(--muted)" }}><code>{p.base_url}</code></div>}
                        </td>
                        <td>{p.provider_type}</td>
                        <td style={{ fontSize: 12 }}>{(p.models_cache || []).join(", ") || "-"}</td>
                        <td>{p.approved_data_class}</td>
                        <td>{p.admin_approved ? "Yes" : "No"}</td>
                        <td>{p.enabled ? "Yes" : "No"}</td>
                        <td>${p.spent_usd.toFixed(2)} / ${p.budget_usd.toFixed(2)}</td>
                        <td style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {!p.admin_approved && (
                            <button type="button" className="btn btn-gold" onClick={() => handleApproveProvider(p.id)}>Approve</button>
                          )}
                          <button type="button" className="btn btn-secondary" onClick={() => handleToggleProvider(p.id)}>
                            {p.enabled ? "Disable" : "Enable"}
                          </button>
                          <button type="button" className="btn btn-secondary" onClick={() => handleTestProvider(p.id)}>Test</button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            <div className="card">
              <h3 style={{ marginTop: 0 }}>External AI Redaction Preview</h3>
              <div style={{ display: "grid", gap: 10 }}>
                <textarea rows={2} value={redactInput} onChange={(e) => setRedactInput(e.target.value)} />
                <div><button className="btn" onClick={handleRedactPreview}>Preview Redaction</button></div>
                {redactOutput && <div className="toast"><strong>Redacted:</strong> <code>{redactOutput}</code></div>}
              </div>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
