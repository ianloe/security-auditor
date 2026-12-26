from worker_base import run_cmd, run_worker_loop


def execute_trivy(job: dict) -> tuple[str, str]:
    target = job["target"]
    mode = "fs" if target.startswith("/") else "image"
    json_out = run_cmd(["trivy", mode, "--format", "json", "--quiet", target], timeout=600)
    return "trivy.json", json_out


if __name__ == "__main__":
    run_worker_loop("trivy", execute_trivy)
