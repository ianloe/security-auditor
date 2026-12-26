import os
from collections.abc import Callable

from worker_base import extract_host, run_cmd_streaming, run_worker_loop


def execute_lynis(job: dict, progress_cb: Callable[[str], None] | None = None) -> tuple[str, str]:
    host = extract_host(job["target"])
    ssh_user = os.environ.get("LYNIS_SSH_USER", "lynis-audit")
    ssh_key = os.environ.get("LYNIS_SSH_KEY_PATH", "/run/secrets/lynis_ssh_key")
    # Run Lynis over SSH with a least-privilege account and 10s connect timeout
    report = run_cmd_streaming(
        [
            "ssh",
            "-i",
            ssh_key,
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "StrictHostKeyChecking=accept-new",
            f"{ssh_user}@{host}",
            "lynis audit system --quick && cat /tmp/lynis-report.dat 2>/dev/null || true",
        ],
        progress_cb=progress_cb,
        timeout=300,
    )
    return "lynis-report.log", report


if __name__ == "__main__":
    run_worker_loop("lynis", execute_lynis)
