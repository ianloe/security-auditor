from worker_base import run_cmd, run_worker_loop


def execute_osv(job: dict) -> tuple[str, str]:
    target = job["target"]
    json_out = run_cmd(["osv-scanner", "scan", "--format", "json", "-r", target], timeout=300)
    return "osv.json", json_out


if __name__ == "__main__":
    run_worker_loop("osv", execute_osv)
