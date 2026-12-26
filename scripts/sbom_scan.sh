#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-./sbom}"
mkdir -p "$OUT_DIR"

echo "[*] Generating CycloneDX SBOM for orchestrator and dashboard using pinned Trivy..."
TRIVY_IMG="ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"

docker run --rm -v "$(pwd):/workspace:ro" "$TRIVY_IMG" fs --format cyclonedx --output - /workspace/orchestrator > "$OUT_DIR/orchestrator-sbom.cdx.json"
docker run --rm -v "$(pwd):/workspace:ro" "$TRIVY_IMG" fs --format cyclonedx --output - /workspace/dashboard > "$OUT_DIR/dashboard-sbom.cdx.json"

echo "[*] Scanning generated SBOMs for vulnerabilities..."
docker run --rm -v "$(pwd)/$OUT_DIR:/sbom:ro" "$TRIVY_IMG" sbom --severity HIGH,CRITICAL --exit-code 0 /sbom/orchestrator-sbom.cdx.json
docker run --rm -v "$(pwd)/$OUT_DIR:/sbom:ro" "$TRIVY_IMG" sbom --severity HIGH,CRITICAL --exit-code 0 /sbom/dashboard-sbom.cdx.json
echo "[+] SBOM generation and scan complete in $OUT_DIR"
