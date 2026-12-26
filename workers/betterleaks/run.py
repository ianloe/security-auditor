import os
import tempfile
from collections.abc import Callable

from worker_base import run_cmd_streaming, run_worker_loop


def execute_betterleaks(job: dict, progress_cb: Callable[[str], None] | None = None) -> tuple[str, str]:
    target = job["target"]
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        tmp_path = tmp.name
    try:
        run_cmd_streaming(
            ["betterleaks", "dir", target, "--report-format", "json", "--report-path", tmp_path, "--exit-code", "0"],
            progress_cb=progress_cb,
            timeout=300,
        )
        with open(tmp_path, encoding="utf-8") as fh:
            return "betterleaks.json", fh.read().strip() or "[]"
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


if __name__ == "__main__":
    run_worker_loop("betterleaks", execute_betterleaks)
