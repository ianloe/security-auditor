import hashlib
import json
import re

SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_PAT]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{16,}"), r"\1[REDACTED_TOKEN]"),
    (
        re.compile(r"(?i)((?:password|passwd|secret|api_key|apikey|access_token|auth_token)\s*[:=]\s*['\"]?)([^\s'\",;]{6,})"),
        r"\1[REDACTED]",
    ),
]


def redact_secrets(text: str) -> str:
    """Redact known secret/credential patterns from scanner reports and logs."""
    result = text
    for pattern, replacement in SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def convert_betterleaks_to_generic_findings(raw_json: str) -> str:
    """
    Convert Betterleaks JSON output to DefectDojo Generic Findings Import JSON,
    redacting all discovered secret values and matched lines.
    """
    raw_json = raw_json.strip()
    if not raw_json:
        return json.dumps({"findings": []})

    items = json.loads(raw_json)
    if isinstance(items, dict) and "findings" in items:
        # Already in generic format; still redact
        return redact_secrets(json.dumps(items))

    if not isinstance(items, list):
        items = [items]

    findings = []
    for item in items:
        rule_id = item.get("RuleID") or item.get("rule_id") or "secret-rule"
        file_path = item.get("File") or item.get("file") or "unknown"
        line = int(item.get("StartLine") or item.get("line") or 1)
        commit = item.get("Commit") or item.get("commit") or ""
        desc = item.get("Description") or f"Hardcoded secret matching rule '{rule_id}'"

        uid_seed = f"{rule_id}:{file_path}:{line}:{commit}"
        uid = hashlib.sha256(uid_seed.encode("utf-8")).hexdigest()[:32]

        findings.append(
            {
                "title": f"Secret Detected: {rule_id} in {file_path}",
                "severity": "High",
                "description": redact_secrets(
                    f"{desc}\nFile: {file_path} (line {line})\nSecret value: [REDACTED]"
                ),
                "mitigation": "Revoke and rotate the exposed credential immediately, and move secrets to a secure vault.",
                "file_path": file_path,
                "line": line,
                "unique_id_from_tool": uid,
            }
        )

    return json.dumps({"findings": findings})
