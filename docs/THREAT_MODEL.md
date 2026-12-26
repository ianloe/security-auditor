# Threat Model of the Internal Security Auditor

## 1. Assets to Protect
- Scan credentials (SSH keys, API tokens, DefectDojo tokens, AI provider keys).
- Scope & authorisation records and append-only audit logs.
- Internal target network reachability (preventing the auditor from being used as an SSRF/pivot vector).
- Vulnerability findings and discovered secrets.

## 2. Threats & Mitigations

| Threat | Mitigation |
| :--- | :--- |
| **SSRF / DNS Rebinding to out-of-scope or metadata IPs** | Dual scope enforcement: Orchestrator pre-flight + Worker post-DNS resolution check (`verify_post_dns`), blocking link-local/multicast and unapproved IPs. |
| **Container Escape via Docker Socket** | Docker socket is **never** mounted into any main-stack container; no `privileged: true`; `cap_drop: [ALL]` + `no-new-privileges:true` everywhere (only Nmap/OpenVAS receive `NET_RAW`/`NET_ADMIN`). |
| **Secret Leakage in Findings, Logs, or AI Calls** | Fernet-encrypted credential store (never returned/logged); `redact_secrets` strips credentials before DefectDojo/DB storage; `redact_for_external_ai` strips secrets, PII, IPs, and internal hostnames before external AI calls. |
| **AI Prompt Injection from Scanned Targets** | Target responses treated as untrusted; AI outputs validated against JSON schema, labelled `ai_generated: true`, and never allowed to alter severity, status, or scope. |
| **Audit Log Tampering** | Append-only `audit_logs` table with SHA-256 hash chaining (`prev_hash` -> `entry_hash`) verifiable via `/api/v1/audit/verify`. |
| **Supply Chain Compromise (e.g. Trivy CVE-2026-33634, LiteLLM 1.82.7/1.82.8)** | All images pinned by immutable SHA-256 digest; Python deps locked in `uv.lock`; compromised versions excluded; SBOM generated and scanned via `scripts/sbom_scan.sh`. |
