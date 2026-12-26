# Third-Party Components & Licences

This file tracks all third-party container images, tools, and libraries used in the Internal Security Auditor, along with their licences. Any licence that restricts internal commercial use or redistribution is explicitly flagged.

## Container Images (Pinned by SHA-256 Digest)

| Component | Version | Digest | Licence | Flags / Notes |
| :--- | :--- | :--- | :--- | :--- |
| PostgreSQL | `18-alpine` | `sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5` | PostgreSQL License (Permissive) | None |
| Redis | `8-alpine` | `sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2` | RSALv2 / SSPLv1 (Redis 7.4+) / AGPLv3 (Redis 8) | **FLAG:** Redis 8 dual-licensed (AGPLv3 / RSALv2 / SSPLv1) — internal use permitted; redistribution/SaaS hosting has copyleft/source-available restrictions |
| Caddy | `2-alpine` | `sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0` | Apache-2.0 | None |
| DefectDojo Django | `3.6.100` | `sha256:e3e3efa4eae23a0d6208a4df87ef8666265360c3e3f6bd7fb7a50e8c293ea266` | BSD-3-Clause | None |
| DefectDojo Nginx | `3.6.100` | `sha256:19fbc300b6c0e4af044435f8c7ac679c50fd44e1099cb49bf6377528204438ae` | BSD-3-Clause / Nginx (2-clause BSD) | None |
| Python Base | `3.13-slim` | `sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f` | PSF License | None |
| OWASP Juice Shop (`lab` profile) | `latest` (pinned digest) | `sha256:c8288fd89be5f223479806211603c3de10c62fc650bba101772f2aef5abeef0d` | MIT | Lab testing only (isolated network) |
| ProjectDiscovery Nuclei | `v3.11.1` | `sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb` | MIT | None |
| testssl.sh | `3.2` | `sha256:4d416222ad11e88e16c715e99ebb159a8f535e2f052dd722099e0a3955202e82` | GPL-2.0 | **FLAG:** GPL-2.0 copyleft if modified and redistributed |
| Nmap (apt package in `worker-nmap`) | `7.9x` (Debian) | Built on `python:3.13-slim` | NPSL | **FLAG:** Nmap Public Source License restricts proprietary/commercial redistribution without OEM licence |
| OWASP ZAP | `2.17.1` | `sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` | Apache-2.0 | None |
| Lynis (apt package in `worker-lynis`) | `3.x` (Debian) | Built on `python:3.13-slim` | GPL-3.0 | **FLAG:** GPL-3.0 copyleft if modified and redistributed |
| Trivy | `0.77.0` | `sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36` | Apache-2.0 | Verified clean post-CVE-2026-33634 (`v0.69.4` excluded) |
| Semgrep CE | `1.189.0` | `sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40` | LGPL-2.1 | **FLAG:** LGPL-2.1 (dynamic linking/redistribution terms apply) |
| Betterleaks | `v1.10.1` | `sha256:f345c1ac502abc51ec334c3d815ad18a79fb1509555fc4496b2cb88e760681b3` | MIT | None |
| OSV-Scanner | `v2.7.1` | `sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde` | Apache-2.0 | None |
| LiteLLM Proxy | `lts` (`1.108.x`+) | `sha256:131a01b2ca3ae85d279c5d99b5e97de4aceaee3167d15de8fd344baef80d3556` | MIT (Core/Proxy) | Verified clean (`1.82.7`/`1.82.8` excluded). **FLAG:** Enterprise modules use Commercial Licence (not used) |
| Node.js (Dashboard build) | `22-alpine` | `sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400` | MIT | Build-time only |
| Nginx (Dashboard static) | `1.27-alpine` | `sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | 2-Clause BSD | None |
| ReportLab (Python PDF) | `>=4.2.5` | PyPI locked in `uv.lock` | BSD-3-Clause | None |
| Prowler (`cloud` profile) | `5.54.0` | `sha256:33862a34842c21148baf27eb8c011df5af1c2c905417548c386cf5d3a3d25256` | Apache-2.0 | None |
| Greenbone ospd-openvas (`network-deep`) | `stable` | `sha256:31a85272abc77521c98451ce6834ed7d2f887e98ff1b26ff3fd94f00d000b169` | GPL-2.0 / GPL-2.0-or-later | **FLAG:** GPL-2.0 copyleft if modified and redistributed |
| Greenbone gvmd (`network-deep`) | `stable` | `sha256:ff520f8bc31a2e27532f2be70d9a2eba1900dcdff922ff0a28b0c00b196078e3` | GPL-2.0-or-later | **FLAG:** GPL-2.0-or-later copyleft if modified and redistributed |
| Greenbone pg-gvm (`network-deep`) | `stable` | `sha256:4f03fb67e8d2fbe142402b5bbf78bda8c89ae5e2b0fa88d6c0a4aa0f72891ad0` | GPL-2.0-or-later / PostgreSQL | **FLAG:** GPL-2.0-or-later copyleft if modified and redistributed |
| Greenbone redis-server (`network-deep`) | `latest` | `sha256:6da6a7c7221aa3ab231961fd6ca001d552b6a2c7727ac6201c6d8a360baa963a` | GPL-2.0-or-later / BSD | None |
| Greenbone vulnerability-tests (`network-deep`) | `latest` | `sha256:ef17ae0f3e619208ada5b7cd8eece47c606b7df245909dbbea63f358f93bd76f` | GPL-2.0-or-later | Greenbone Community NVT Feed |
| PentAGI (`phase7-agent-vm`, separate VM) | `vxcontrol/pentagi` | Deployed on isolated disposable VM | MIT (+ Authorized-Use EULA) | Runs on separate VM with external firewall scope enforcement |
