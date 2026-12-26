import os
import time
from collections.abc import Callable

from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp
from gvm.transforms import EtreeCheckCommandTransform

from worker_base import extract_host, run_worker_loop

# Standard Greenbone "Full and fast" scan config UUID
FULL_AND_FAST_CONFIG_ID = "daba56c8-73ec-11df-a475-002264764cea"
OPENVAS_SCANNER_ID = "08b69003-5fc2-4037-a479-93b440211c73"


def execute_openvas(job: dict, progress_cb: Callable[[str], None] | None = None) -> tuple[str, str]:
    sock_path = os.environ.get("GVMD_SOCKET", "/run/gvmd/gvmd.sock")
    gvmd_user = os.environ.get("GVMD_USER", "admin")
    gvmd_password = os.environ.get("GVMD_PASSWORD", "admin")
    host = extract_host(job["target"])

    if not os.path.exists(sock_path):
        raise RuntimeError(
            f"Greenbone gvmd socket not found at {sock_path}. Start the 'network-deep' profile: docker compose --profile network-deep up -d"
        )

    def emit(msg: str) -> None:
        if progress_cb:
            progress_cb(msg)

    lines = [f"[openvas] Connecting to gvmd at {sock_path} for target {host}..."]
    emit("\n".join(lines))

    connection = UnixSocketConnection(path=sock_path)
    with Gmp(connection=connection, transform=EtreeCheckCommandTransform()) as gmp:
        gmp.authenticate(gvmd_user, gvmd_password)

        cfgs = gmp.get_scan_configs().findall("config")
        if not cfgs:
            raise RuntimeError(
                "Greenbone has no scan configs loaded yet (CONFIGS=[]). "
                "Sync the Greenbone feed (data-objects & vulnerability-tests) into gvmd_data first."
            )
        config_id = next((c.get("id") for c in cfgs if c.findtext("name") == "Full and fast"), cfgs[0].get("id"))

        target_resp = gmp.create_target(
            name=f"audit-{job['scan_id'][:8]}",
            hosts=[host],
            port_range="T:1-65535",
        )
        target_id = target_resp.get("id")

        task_resp = gmp.create_task(
            name=f"task-{job['scan_id'][:8]}",
            config_id=config_id,
            target_id=target_id,
            scanner_id=OPENVAS_SCANNER_ID,
        )
        task_id = task_resp.get("id")
        start_resp = gmp.start_task(task_id)
        report_id = start_resp.findtext("report_id")

        lines.append(f"[openvas] Task {task_id} started (report {report_id}).")
        emit("\n".join(lines))

        while True:
            task = gmp.get_task(task_id=task_id).find("task")
            status = task.findtext("status") if task is not None else "Unknown"
            progress = task.findtext("progress") if task is not None else "0"
            lines.append(f"[openvas] Status: {status} ({progress}%)")
            emit("\n".join(lines[-25:]))
            if status in {"Done", "Stopped", "Interrupted"}:
                break
            time.sleep(5)

        report_xml = gmp.get_report(report_id=report_id, ignore_pagination=True)
        import xml.etree.ElementTree as ET

        return "openvas.xml", ET.tostring(report_xml, encoding="unicode")


if __name__ == "__main__":
    run_worker_loop("openvas", execute_openvas)
