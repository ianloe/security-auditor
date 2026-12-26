import os

from worker_base import extract_host, run_cmd, run_worker_loop


def execute_lynis(job: dict) -> tuple[str, str]:
    host = extract_host(job["target"])
    ssh_user = os.environ.get("LYNIS_SSH_USER", "lynis-audit")
    ssh_key = os.environ.get("LYNIS_SSH_KEY_PATH", "/run/secrets/lynis_ssh_key")
    # Run Lynis over SSH with a least-privilege account
    report = run_cmd(
        [
            "ssh",
            "-i",
            ssh_key,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            f"{ssh_user}@{host}",
            "lynis audit system --quick --quiet && cat /tmp/lynis-report.dat 2>/dev/null || true",
        ],
        timeout=300,
    )
    return "lynis-report.dat", report


if __name__ == "__main__":
    run_worker_loop("lynis", execute_lynis)
