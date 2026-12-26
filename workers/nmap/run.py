import ipaddress

from worker_base import extract_host, run_cmd, run_worker_loop


def execute_nmap(job: dict) -> tuple[str, str]:
    host = extract_host(job["target"])
    is_cidr = False
    try:
        net = ipaddress.ip_network(host, strict=False)
        is_cidr = net.num_addresses > 1
    except ValueError:
        pass

    if is_cidr:
        # Fast discovery + top 100 ports for subnets so /24 completes within seconds
        cmd = ["nmap", "-sT", "--top-ports", "100", "-T4", "--min-rate", "100", "--max-rate", "300", "--max-retries", "2", "--host-timeout", "30s", "-oX", "-", host]
    else:
        cmd = ["nmap", "-sV", "-Pn", "--top-ports", "1000", "-T4", "--min-rate", "50", "--max-rate", "300", "--max-retries", "2", "--version-intensity", "2", "--host-timeout", "120s", "-oX", "-", host]

    xml_out = run_cmd(cmd, timeout=300)
    return "nmap.xml", xml_out


if __name__ == "__main__":
    run_worker_loop("nmap", execute_nmap)
