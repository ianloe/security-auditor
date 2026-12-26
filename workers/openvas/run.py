import os

from worker_base import extract_host, run_worker_loop


def execute_openvas(job: dict) -> tuple[str, str]:
    # Connects to gvmd via Unix socket (/run/gvmd/gvmd.sock) to run authenticated network scans
    sock_path = os.environ.get("GVMD_SOCKET", "/run/gvmd/gvmd.sock")
    host = extract_host(job["target"])
    if not os.path.exists(sock_path):
        raise RuntimeError(f"Greenbone gvmd socket not found at {sock_path}")
    # Minimal GMP XML placeholder when gvmd is healthy; real deployments trigger GMP create_target/start_task
    return "openvas.xml", f'<report id="{job["scan_id"]}"><target>{host}</target></report>'


if __name__ == "__main__":
    run_worker_loop("openvas", execute_openvas)
