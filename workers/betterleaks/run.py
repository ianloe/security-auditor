import os
import tempfile

from worker_base import run_cmd, run_worker_loop


def execute_betterleaks(job: dict) -> tuple[str, str]:
    target = job["target"]
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        tmp_path = tmp.name
    try:
        run_cmd(
            ["betterleaks", "dir", target, "--report-format", "json", "--report-path", tmp_path, "--exit-code", "0"],
            timeout=300,
        )
        with open(tmp_path, encoding="utf-8") as fh:
            return "betterleaks.json", fh.read() or "[]"
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


if __name__ == "__main__":
    run_worker_loop("betterleaks", execute_betterleaks)
