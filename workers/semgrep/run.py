import os
import tempfile
from collections.abc import Callable

from worker_base import run_cmd_streaming, run_worker_loop


def execute_semgrep(job: dict, progress_cb: Callable[[str], None] | None = None) -> tuple[str, str]:
    target = job["target"]
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        json_path = tmp.name
    try:
        out = run_cmd_streaming(
            ["semgrep", "scan", "--config", "auto", "--json", "--output", json_path, target],
            progress_cb=progress_cb,
            timeout=600,
        )
        with open(json_path, encoding="utf-8") as fh:
            content = fh.read().strip()
        if not content:
            raise RuntimeError(f"Semgrep produced no JSON report for '{target}': {out[-400:]}")
        return "semgrep.json", content
    finally:
        if os.path.exists(json_path):
            os.unlink(json_path)


if __name__ == "__main__":
    run_worker_loop("semgrep", execute_semgrep)
