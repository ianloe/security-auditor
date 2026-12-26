import os
import tempfile
from collections.abc import Callable

from worker_base import run_cmd_streaming, run_worker_loop


def execute_nuclei(job: dict, progress_cb: Callable[[str], None] | None = None) -> tuple[str, str]:
    target = job["target"]
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as tmp:
        jsonl_path = tmp.name

    try:
        # Stream live progress/stats & findings to View Results while writing JSONL for DefectDojo
        cmd = [
            "nuclei",
            "-u",
            target,
            "-jsonl",
            "-o",
            jsonl_path,
            "-stats",
            "-si",
            "5",
            "-rl",
            "50",
            "-etags",
            "dos,fuzz,bruteforce,intrusive",
        ]
        run_cmd_streaming(cmd, progress_cb=progress_cb, timeout=600)
        with open(jsonl_path, encoding="utf-8") as fh:
            content = fh.read().strip()
        return "nuclei.jsonl", (content + "\n") if content else "{}\n"
    finally:
        if os.path.exists(jsonl_path):
            os.unlink(jsonl_path)


if __name__ == "__main__":
    run_worker_loop("nuclei", execute_nuclei)
