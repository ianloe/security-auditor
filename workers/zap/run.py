import os
import tempfile

from worker_base import run_cmd, run_worker_loop


def execute_zap(job: dict) -> tuple[str, str]:
    target = job["target"]
    script = "/zap/zap-full-scan.py" if job.get("intrusive_approved") else "/zap/zap-baseline.py"
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        tmp_path = tmp.name
    try:
        run_cmd(["python3", script, "-t", target, "-J", tmp_path, "-I"], timeout=600)
        with open(tmp_path, encoding="utf-8") as fh:
            return "zap.json", fh.read() or "{}"
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


if __name__ == "__main__":
    run_worker_loop("zap", execute_zap)
