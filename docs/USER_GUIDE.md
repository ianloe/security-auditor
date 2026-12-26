# User Guide

## 1. Roles
- **Administrator**: Full system, user, SLA, AI provider, and scope management.
- **Auditor**: Asset/scope management, scan execution, finding triage, risk acceptance, and report generation.
- **System Owner**: Views and re-tests findings only for their own assets; updates fix status (`in_progress`, `fixed_awaiting_verification`).
- **Read-Only**: Views dashboard, coverage, and reports.

## 2. Scope & Scanning
- Every scan requires an active, unexpired **Scope** entry with owner, approver, authorisation reference, allowed scan types, and optional UTC time window.
- Fragile systems (`excluded` or `discovery_only`) are protected automatically.
- Use the **Global Stop** button (`POST /api/v1/system/stop`) to halt all queued/running scans immediately.

## 3. Fix Workflow & Re-tests
- Workflow: `new` -> `triaged` -> `assigned` -> `in_progress` -> `fixed_awaiting_verification` -> `verified_closed` (via successful re-scan only).
- Click **Re-test** on any finding to queue a targeted verification scan. Failed scans never close findings. Reappearing findings reopen automatically as regressions.

## 4. A4 PDF Reports
- Generate Executive Summary, Technical, System Owner, or Fix Progress A4 PDFs from the **Reports** tab. Every report includes a SHA-256 hash for reproducibility.
