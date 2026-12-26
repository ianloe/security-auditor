# Administrator Guide

## 1. Deployment & TLS
- Run `./scripts/setup.sh` to generate `.env` with random secrets and start the stack.
- Caddy (`proxy/Caddyfile`) terminates TLS (`tls internal` by default; mount your internal CA/cert for production).
- PostgreSQL and Redis are on `backend` (`internal: true`) with **no ports published** to the host.

## 2. Authentication (Local MFA & OIDC)
- Local users support TOTP MFA (`/api/v1/auth/mfa/setup` and `/verify`).
- To enable OIDC, set `OIDC_ENABLED=true`, `OIDC_ISSUER`, `OIDC_CLIENT_ID`, and `OIDC_CLIENT_SECRET` in `.env`.

## 3. Multi-Model AI Gateway
- External providers are **disabled and unapproved** by default.
- Administrators add providers via `POST /api/v1/ai/providers` and explicitly approve external providers via `POST /api/v1/ai/providers/{id}/approve`.
- Secrets, PII, internal hostnames, and IPs are automatically redacted before any external call.

## 4. Updating Scanners & Vulnerability Feeds
1. Check official GitHub releases for new clean versions (never use `latest`; verify signatures/provenance).
2. Resolve the new immutable SHA-256 digest via `docker buildx imagetools inspect <image>:<tag>`.
3. Update the digest in `docker-compose.yml` and `THIRD_PARTY.md`.
4. Run `./scripts/sbom_scan.sh` to regenerate and scan the SBOM.
5. Refresh Nuclei templates (`nuclei -ut`), Trivy DB, and Greenbone NVT feeds (`greenbone-feed-sync`) on a weekly schedule.

## 5. Backup & Restore
- Backup: `./scripts/backup_restore.sh backup ./backups`
- Restore: `./scripts/backup_restore.sh restore ./backups/auditor-backup-<timestamp>.tar.gz`
