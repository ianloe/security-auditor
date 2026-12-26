import ipaddress
import json
import logging
import os
import socket
import subprocess
import time
from collections.abc import Callable
from urllib.parse import urlparse

import httpx
import redis

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("scanner-worker")


class WorkerScopeError(Exception):
    """Raised when worker-side post-DNS scope verification fails."""


def extract_host(target: str) -> str:
    if "://" in target:
        parsed = urlparse(target)
        if not parsed.hostname:
            raise WorkerScopeError(f"Invalid URL target: {target}")
        return parsed.hostname
    if ":" in target and not target.startswith("["):
        try:
            ipaddress.ip_network(target, strict=False)
            return target
        except ValueError:
            return target.split(":", 1)[0]
    return target


def verify_post_dns(target: str, approved_cidr_or_ips: list[str]) -> list[str]:
    host = extract_host(target)
    try:
        candidate = ipaddress.ip_network(host, strict=False)
        for allowed in approved_cidr_or_ips:
            if candidate.subnet_of(ipaddress.ip_network(allowed, strict=False)):  # type: ignore[arg-type]
                return [str(candidate)]
        raise WorkerScopeError(f"Target {host} outside approved scope {approved_cidr_or_ips}")
    except ValueError:
        pass

    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    resolved = sorted({info[4][0] for info in infos})
    if not resolved:
        raise WorkerScopeError(f"DNS returned no IPs for {host}")

    for ip_str in resolved:
        ip_obj = ipaddress.ip_address(ip_str)
        if not any(ip_obj in ipaddress.ip_network(a, strict=False) for a in approved_cidr_or_ips):
            raise WorkerScopeError(f"Post-DNS check failed: {host} -> {ip_str} not in {approved_cidr_or_ips}")
    return resolved


def run_worker_loop(scan_type: str, execute_fn: Callable[[dict], tuple[str, str]]) -> None:
    redis_url = os.environ["REDIS_URL"]
    orch_url = os.environ.get("ORCHESTRATOR_URL", "http://orchestrator:8000").rstrip("/")
    worker_token = os.environ.get("WORKER_API_TOKEN", "")
    queue_name = f"queue:scan:{scan_type}"

    r = redis.from_url(redis_url, decode_responses=True)
    logger.info("Worker '%s' listening on %s", scan_type, queue_name)

    while True:
        item = r.blpop(queue_name, timeout=5)
        if not item:
            continue
        _, raw_job = item
        job = json.loads(raw_job)
        scan_id = job["scan_id"]
        headers = {"Authorization": f"Bearer {worker_token}"} if worker_token else {}

        try:
            verify_post_dns(job["target"], job["approved_cidr_or_ips"])
            try:
                with httpx.Client(timeout=10.0) as client:
                    client.post(f"{orch_url}/api/v1/scans/{scan_id}/ingest", headers=headers, json={"status": "running"})
            except Exception:
                pass
            filename, report_content = execute_fn(job)
            payload = {"status": "completed", "report_content": report_content, "filename": filename}
        except Exception as exc:
            logger.exception("Scan %s failed", scan_id)
            payload = {"status": "failed", "error_message": str(exc)}

        try:
            with httpx.Client(timeout=30.0) as client:
                client.post(f"{orch_url}/api/v1/scans/{scan_id}/ingest", headers=headers, json=payload)
        except Exception:
            logger.exception("Failed to report scan %s to orchestrator", scan_id)
        time.sleep(0.1)


def run_cmd(cmd: list[str], timeout: int = 300) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"Command {cmd[0]} failed ({proc.returncode}): {proc.stderr[:400]}")
    return proc.stdout
