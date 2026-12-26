import re

import httpx

from app.config import settings

DEFECTDOJO_PARSER_MAP: dict[str, str] = {
    "nmap": "Nmap",
    "nuclei": "Nuclei",
    "testssl": "Testssl Scan",
    "zap": "Zed Attack Proxy",
    "zap_active": "Zed Attack Proxy",
    "lynis": "Lynis",
    "trivy": "Trivy Scan",
    "semgrep": "Semgrep JSON Report",
    "betterleaks": "Generic Findings Import",
    "osv": "OSV Scanner",
    "openvas": "OpenVAS Parser",
    "prowler": "Prowler Scan",
}


def _to_plain_text(raw: str) -> str:
    # Remove <style>/<script> blocks and HTML tags, then collapse whitespace
    cleaned = re.sub(r"(?is)<(style|script)[^>]*>.*?</\1>", " ", raw)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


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
        files = {"file": (filename, report_bytes, "application/octet-stream")}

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
