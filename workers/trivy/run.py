import os
import tempfile
from collections.abc import Callable

from worker_base import run_cmd_streaming, run_worker_loop


def execute_trivy(job: dict, progress_cb: Callable[[str], None] | None = None) -> tuple[str, str]:
    target = job["target"]
    mode = "fs" if target.startswith("/") else "image"
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        json_path = tmp.name
    try:
        run_cmd_streaming(
            ["trivy", mode, "--format", "json", "--output", json_path, target],
            progress_cb=progress_cb,
            timeout=600,
        )
        with open(json_path, encoding="utf-8") as fh:
            return "trivy.json", fh.read() or ""
    finally:
        if os.path.exists(json_path):
            os.unlink(json_path)


if __name__ == "__main__":
    run_worker_loop("trivy", execute_trivy)
