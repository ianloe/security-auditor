from worker_base import run_cmd, run_worker_loop


def execute_nuclei(job: dict) -> tuple[str, str]:
    target = job["target"]
    # Exclude DoS, fuzzing, brute-force, and intrusive templates by default
    jsonl_out = run_cmd(
        [
            "nuclei",
            "-u",
            target,
            "-jsonl",
            "-silent",
            "-rl",
            "50",
            "-etags",
            "dos,fuzz,bruteforce,intrusive",
        ],
        timeout=600,
    )
    return "nuclei.jsonl", jsonl_out or "{}\n"


if __name__ == "__main__":
    run_worker_loop("nuclei", execute_nuclei)
