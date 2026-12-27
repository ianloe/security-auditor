<div align="center">
  <img src="docs/assets/logo.jpg" alt="Internal Security Auditor Logo" width="220" />
  <h1>Tactics Solutions Internal Security Auditor</h1>
  <p>
    Self-hosted, scope-enforced security auditing, vulnerability management, and AI-assisted verification platform for internal systems.
  </p>
</div>

---

## Overview

The **Internal Security Auditor** orchestrates maintained open-source security scanners, deduplicates and tracks findings in **DefectDojo (OSS)**, enforces strict pre-flight and post-DNS scope controls, provides a manager-readable **React + TypeScript** dashboard with **A4 PDF reporting**, and integrates a policy-controlled **Multi-Model AI Gateway (LiteLLM Proxy)** plus **PentAGI** AI-assisted testing on an isolated disposable VM.

## Architecture

- **Reverse Proxy (`caddy:2-alpine`)**: TLS termination in front of everything; no database or Redis ports are published.
- **System of Record (`DefectDojo v3.6.100`)**: Findings, deduplication (`reimport-scan`), status, SLAs, risk acceptance, and history backed by PostgreSQL.
- **Orchestrator (`Python + FastAPI`)**: Manages assets, scope, schedules, scan runs, RBAC (local + TOTP MFA and OIDC), encrypted credentials, append-only hash-chained audit logs, and A4 PDF report generation.
- **Scanner Workers (Redis-queued, non-privileged, no Docker socket)**: One isolated container per scanner with post-DNS IP verification.
- **Dashboard (`React + TypeScript`)**: Manager-readable Overview, Scans & Scope with plain-English test descriptions and live streaming output, per-test Asset Coverage (with host-inapplicable tests greyed out), Findings & Fixes (showing asset, severity, and single-finding **Re-test**), A4 PDF exports (Executive, Technical, System Owner, Fix Progress), and **AI Gateway & PentAGI** LLM configuration.
- **Multi-Model AI Gateway (`LiteLLM Proxy`)**: Internal-only gateway with encrypted keys, USD budgets, capability checks, pre-call PII/secret/IP/hostname redaction, and strict data-class fallback rules.
- **AI-Assisted Testing (`PentAGI`)**: Deployed on a separate disposable VM with host-level `iptables` (`DOCKER-USER`) scope enforcement, local Ollama default, human approval per run, stop button, full command log, and `"AI-reported, unverified"` DefectDojo import.

## Scanners

### Core Profile
| Area | Tool | DefectDojo Parser |
| :--- | :--- | :--- |
| Asset & port discovery | **Nmap** (`7.993`) | `Nmap` |
| Known CVEs & misconfigurations | **Nuclei** (`v3.11.1`) | `Nuclei` |
| Web applications & APIs | **OWASP ZAP** (`2.17.1`, passive baseline default) | `Zed Attack Proxy` |
| TLS & certificates | **testssl.sh** (`3.2`) | `Testssl Scan` |
| Linux host hardening | **Lynis** (`3.1.7`, over SSH least-privilege) | `Lynis` |
| Container images, filesystems & IaC | **Trivy** (`0.77.0`, clean post-CVE-2026-33634) | `Trivy Scan` |
| Source code SAST | **Semgrep CE** (`1.189.0`) | `Semgrep JSON Report` |
| Secrets detection | **Betterleaks** (`v1.10.1`, redacted) | `Generic Findings Import` |
| Dependencies SCA | **OSV-Scanner** (`v2.7.1`) | `OSV Scanner` |

### Optional Compose Profiles
- `network-deep`: **Greenbone Community Edition (OpenVAS)** for authenticated network scans (`OpenVAS Parser`).
- `cloud`: **Prowler** (`5.54.0`) for AWS, Azure, GCP, and Kubernetes (`Prowler Scan`).
- `lab`: Isolated **OWASP Juice Shop** target on an internal network for automated testing.

## Quick Start

```bash
chmod +x scripts/setup.sh scripts/sbom_scan.sh scripts/backup_restore.sh
./scripts/setup.sh
```

- **Dashboard:** `https://localhost/`
- **DefectDojo:** `https://localhost/defectdojo/`
- **API Docs:** `https://localhost/docs`

### Lynis SSH Setup (Linux Host Hardening)
`worker-lynis` mounts `./secrets/lynis_ssh_key` (gitignored) read-only at `/run/secrets/lynis_ssh_key` and connects as `lynis-audit`:
```bash
mkdir -p secrets
ssh-keygen -t ed25519 -f secrets/lynis_ssh_key -N "" -C "lynis-audit@security-auditor"
chmod 600 secrets/lynis_ssh_key
```
Install `lynis` and add `secrets/lynis_ssh_key.pub` to `/home/lynis-audit/.ssh/authorized_keys` on each target Linux host.

### Optional Profiles & Operations

```bash
# Start with isolated lab target
docker compose --profile lab up -d

# Start with Greenbone (OpenVAS) and Prowler
docker compose --profile network-deep --profile cloud up -d

# Generate & scan CycloneDX SBOMs
./scripts/sbom_scan.sh

# Backup & restore PostgreSQL + config
./scripts/backup_restore.sh backup ./backups
./scripts/backup_restore.sh restore ./backups/auditor-backup-<timestamp>.tar.gz
```

## Minimum Hardware Sizing

| Deployment Profile | CPU | RAM | Disk | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Core Stack (without Greenbone)** | 4 vCPU | 8 GB | 40 GB SSD | DefectDojo, Postgres, Redis, Orchestrator, Dashboard, Caddy, 9 Core Workers |
| **Core + LiteLLM + Lab Profile** | 4–6 vCPU | 12 GB | 60 GB SSD | Adds LiteLLM Proxy and Juice Shop |
| **Full Stack with Greenbone (`network-deep`)** | 8 vCPU | 16–24 GB | 100 GB SSD | Greenbone NVT/CVE feed sync and `ospd-openvas` require >= 8 GB dedicated RAM |
| **Phase 7 PentAGI VM (Separate Host)** | 4 vCPU | 8–16 GB | 50 GB SSD | Separate disposable VM (+ GPU/32 GB RAM for local Ollama/vLLM) |

## Running Automated Tests

```bash
cd orchestrator
uv run pytest -v
```

## Documentation

- [Administrator Guide](docs/ADMIN_GUIDE.md)
- [User Guide](docs/USER_GUIDE.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Third-Party Components & Licences](THIRD_PARTY.md)
