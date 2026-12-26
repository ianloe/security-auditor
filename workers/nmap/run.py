from worker_base import extract_host, run_cmd, run_worker_loop


def execute_nmap(job: dict) -> tuple[str, str]:
    host = extract_host(job["target"])
    # Non-intrusive service/port discovery with rate limiting
    xml_out = run_cmd(["nmap", "-sV", "-Pn", "--max-rate", "100", "-oX", "-", host], timeout=300)
    return "nmap.xml", xml_out


if __name__ == "__main__":
    run_worker_loop("nmap", execute_nmap)
