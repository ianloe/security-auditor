import re
import xml.etree.ElementTree as ET

import httpx

from app.config import settings

DEFECTDOJO_PARSER_MAP: dict[str, str] = {
    "nmap": "Nmap Scan",
    "nuclei": "Nuclei Scan",
    "testssl": "Testssl Scan",
    "zap": "ZAP Scan",
    "zap_active": "ZAP Scan",
    "lynis": "Lynis Scan",
    "trivy": "Trivy Scan",
    "semgrep": "Semgrep JSON Report",
    "betterleaks": "Generic Findings Import",
    "osv": "OSV Scan",
    "openvas": "OpenVAS Parser",
    "prowler": "Prowler Scan",
}


def _to_plain_text(raw: str) -> str:
    # Remove <style>/<script> blocks and HTML tags, then collapse whitespace
    cleaned = re.sub(r"(?is)<(style|script)[^>]*>.*?</\1>", " ", raw)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _normalize_nmap_xml(report_bytes: bytes) -> bytes:
    """Ensure every <host> has a <hostnames/> child so DefectDojo's Nmap parser never crashes on None."""
    try:
        root = ET.fromstring(report_bytes)
        for host in root.findall("host"):
            if host.find("hostnames") is None:
                ET.SubElement(host, "hostnames")
        return ET.tostring(root, encoding="utf-8", xml_declaration=True)
    except ET.ParseError:
        return report_bytes


class DefectDojoError(Exception):
    """Raised when DefectDojo API returns an error."""


class DefectDojoClient:
    def __init__(
        self,
        base_url: str | None = None,
        api_token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = (base_url or settings.defectdojo_url).rstrip("/")
        self.api_token = api_token if api_token is not None else settings.defectdojo_api_token
        self.transport = transport

    async def reimport_scan(
        self,
        *,
        scan_type: str,
        product_name: str,
        engagement_name: str,
        report_bytes: bytes,
        filename: str = "report.json",
    ) -> dict:
        parser_name = DEFECTDOJO_PARSER_MAP.get(scan_type)
        if not parser_name:
            raise DefectDojoError(f"No DefectDojo parser mapped for scan_type '{scan_type}'")

        headers = {}
        if self.api_token:
            headers["Authorization"] = f"Token {self.api_token}"

        data = {
            "scan_type": parser_name,
            "product_name": product_name,
            "product_type_name": "Internal Systems",
            "engagement_name": engagement_name,
            "auto_create_context": "true",
            "close_old_findings": "false",
            "skip_duplicates": "true",
            "active": "true",
            "verified": "false",
        }
        payload_bytes = _normalize_nmap_xml(report_bytes) if scan_type == "nmap" else report_bytes
        files = {"file": (filename, payload_bytes, "application/octet-stream")}

        try:
            async with httpx.AsyncClient(transport=self.transport, timeout=60.0) as client:
                resp = await client.post(
                    f"{self.base_url}/api/v2/reimport-scan/",
                    headers=headers,
                    data=data,
                    files=files,
                )
        except httpx.HTTPError as exc:
            raise DefectDojoError(f"DefectDojo connection error: {exc}") from exc
        if resp.status_code not in (200, 201):
            detail = _to_plain_text(resp.text)[:400]
            raise DefectDojoError(f"DefectDojo reimport failed ({resp.status_code}): {detail}")
        return resp.json()

    async def list_findings_for_test(self, test_id: int) -> list[dict]:
        """Fetch findings for a DefectDojo test ID (best-effort, returns [] on error)."""
        headers = {}
        if self.api_token:
            headers["Authorization"] = f"Token {self.api_token}"
        try:
            async with httpx.AsyncClient(transport=self.transport, timeout=30.0) as client:
                resp = await client.get(
                    f"{self.base_url}/api/v2/findings/",
                    headers=headers,
                    params={"test": test_id, "limit": 500},
                )
            if resp.status_code == 200:
                return resp.json().get("results", []) or []
        except httpx.HTTPError:
            pass
        return []
