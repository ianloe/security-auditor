import ipaddress
import os
import tempfile
from collections.abc import Callable

from worker_base import extract_host, run_cmd_streaming, run_worker_loop


def execute_nmap(job: dict, progress_cb: Callable[[str], None] | None = None) -> tuple[str, str]:
    host = extract_host(job["target"])
    is_cidr = False
    try:
        net = ipaddress.ip_network(host, strict=False)
        is_cidr = net.num_addresses > 1
    except ValueError:
        pass

    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
        xml_path = tmp.name

    try:
        if is_cidr:
            cmd = [
                "nmap", "-v", "--stats-every", "5s",
                "-sT", "--top-ports", "100", "-T4", "--min-rate", "100", "--max-rate", "300",
                "--max-retries", "2", "--host-timeout", "30s", "-oX", xml_path, host,
            ]
        else:
            cmd = [
                "nmap", "-v", "--stats-every", "5s",
                "-sV", "-Pn", "--top-ports", "1000", "-T4", "--min-rate", "50", "--max-rate", "300",
                "--max-retries", "2", "--version-intensity", "2", "--host-timeout", "120s", "-oX", xml_path, host,
            ]

        run_cmd_streaming(cmd, progress_cb=progress_cb, timeout=300)
        with open(xml_path, encoding="utf-8") as fh:
            return "nmap.xml", fh.read()
    finally:
        if os.path.exists(xml_path):
            os.unlink(xml_path)


if __name__ == "__main__":
    run_worker_loop("nmap", execute_nmap)
