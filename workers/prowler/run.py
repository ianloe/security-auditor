import os
import tempfile

from worker_base import run_cmd, run_worker_loop


def execute_prowler(job: dict) -> tuple[str, str]:
    provider = job["target"]  # e.g. aws, azure, gcp, kubernetes
    if provider not in {"aws", "azure", "gcp", "kubernetes"}:
        provider = "aws"
    with tempfile.TemporaryDirectory() as tmpdir:
        run_cmd(["prowler", provider, "-M", "json-asff", "-o", tmpdir], timeout=900)
        for name in os.listdir(tmpdir):
            if name.endswith(".json"):
                with open(os.path.join(tmpdir, name), encoding="utf-8") as fh:
                    return name, fh.read()
    return "prowler.json", "[]"


if __name__ == "__main__":
    run_worker_loop("prowler", execute_prowler)
