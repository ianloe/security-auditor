import os
import tempfile
from collections.abc import Callable

from worker_base import run_cmd_streaming, run_worker_loop


def execute_prowler(job: dict, progress_cb: Callable[[str], None] | None = None) -> tuple[str, str]:
    provider = job["target"]  # aws, azure, gcp, kubernetes
    if provider not in {"aws", "azure", "gcp", "kubernetes"}:
        provider = "aws"
    with tempfile.TemporaryDirectory() as tmpdir:
        out = run_cmd_streaming(
            ["/home/prowler/.venv/bin/prowler", provider, "-M", "json-asff", "-o", tmpdir],
            progress_cb=progress_cb,
            timeout=900,
        )
        for name in os.listdir(tmpdir):
            if name.endswith(".json"):
                with open(os.path.join(tmpdir, name), encoding="utf-8") as fh:
                    content = fh.read().strip()
                    if content:
                        return name, content
        raise RuntimeError(f"Prowler produced no JSON report for '{provider}': {out[-400:]}")


if __name__ == "__main__":
    run_worker_loop("prowler", execute_prowler)
