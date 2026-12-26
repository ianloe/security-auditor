from worker_base import run_cmd, run_worker_loop


def execute_semgrep(job: dict) -> tuple[str, str]:
    target = job["target"]
    json_out = run_cmd(["semgrep", "scan", "--config", "auto", "--json", "--quiet", target], timeout=600)
    return "semgrep.json", json_out


if __name__ == "__main__":
    run_worker_loop("semgrep", execute_semgrep)
