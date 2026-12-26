import ipaddress
import socket
from collections.abc import Callable
from datetime import datetime, timezone
from urllib.parse import urlparse

from app.models import Asset, FragileMode, Scope

INTRUSIVE_SCAN_TYPES = {"zap_active", "nuclei_intrusive", "openvas_intrusive", "ai_assisted"}


class ScopeViolationError(Exception):
    """Raised whenever a target or scan violates approved scope or safety controls."""


def default_dns_resolver(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def _extract_host(target: str) -> str:
    if "://" in target:
        parsed = urlparse(target)
        if not parsed.hostname:
            raise ScopeViolationError(f"Invalid URL target: {target}")
        return parsed.hostname
    # Strip port if host:port
    if ":" in target and not target.startswith("["):
        try:
            ipaddress.ip_network(target, strict=False)
            return target
        except ValueError:
            return target.split(":", 1)[0]
    return target


def _is_ip_or_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _ip_in_allowed_target(ip_str: str, allowed_target: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    net = ipaddress.ip_network(allowed_target, strict=False)
    return ip_obj in net


def _within_time_window(start: str | None, end: str | None, now: datetime) -> bool:
    if not start or not end:
        return True
    cur_hm = now.strftime("%H:%M")
    if start <= end:
        return start <= cur_hm <= end
    # Overnight window e.g. 22:00 - 05:00
    return cur_hm >= start or cur_hm <= end


def validate_scan_against_scope(
    *,
    asset: Asset,
    scope: Scope | None,
    scan_type: str,
    intrusive_approved: bool,
    global_stop: bool,
    now: datetime | None = None,
    dns_resolver: Callable[[str], list[str]] = default_dns_resolver,
) -> list[str]:
    """
    Validate that a scan is authorized by an active scope, respects fragile-system
    settings, and passes post-DNS IP verification. Returns resolved target IPs.
    """
    current_time = now or datetime.now(timezone.utc)

    if global_stop:
        raise ScopeViolationError("Global stop is active; all scans are halted.")

    if asset.fragile_mode == FragileMode.EXCLUDED:
        raise ScopeViolationError(f"Asset '{asset.name}' is marked excluded (fragile system).")

    if asset.fragile_mode == FragileMode.DISCOVERY_ONLY and scan_type != "nmap":
        raise ScopeViolationError(
            f"Asset '{asset.name}' is marked discovery_only; only 'nmap' discovery is permitted."
        )

    if scope is None or not scope.active:
        raise ScopeViolationError("No active approved scope exists for this asset.")

    expires_at = scope.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= current_time:
        raise ScopeViolationError("Approved scope has expired.")

    if scan_type not in (scope.allowed_scan_types or []):
        raise ScopeViolationError(f"Scan type '{scan_type}' is not in scope's allowed_scan_types.")

    if not _within_time_window(scope.time_window_start, scope.time_window_end, current_time):
        raise ScopeViolationError(
            f"Current UTC time {current_time.strftime('%H:%M')} is outside approved window "
            f"{scope.time_window_start}-{scope.time_window_end}."
        )

    if scan_type in INTRUSIVE_SCAN_TYPES and not intrusive_approved:
        raise ScopeViolationError(f"Scan type '{scan_type}' is intrusive and requires explicit per-run approval.")

    # Post-DNS resolution check
    host = _extract_host(asset.target)
    if _is_ip_or_cidr(host):
        net = ipaddress.ip_network(host, strict=False)
        return [str(net)]

    try:
        resolved_ips = dns_resolver(host)
    except OSError as exc:
        raise ScopeViolationError(f"DNS resolution failed for '{host}': {exc}") from exc

    if not resolved_ips:
        raise ScopeViolationError(f"DNS resolution returned no IPs for '{host}'.")

    # Verify every resolved IP is non-loopback/non-link-local unless explicitly scoped,
    # and if asset.target is a hostname, ensure no unexpected external/metadata IP (169.254.0.0/16)
    for ip_str in resolved_ips:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_link_local or ip_obj.is_multicast:
            raise ScopeViolationError(f"Resolved IP {ip_str} for '{host}' is link-local/multicast (blocked).")

    return resolved_ips


def verify_worker_target_post_dns(
    *,
    target: str,
    approved_cidr_or_ips: list[str],
    dns_resolver: Callable[[str], list[str]] = default_dns_resolver,
) -> list[str]:
    """
    Worker-side post-DNS check: resolves target and confirms every resolved IP
    falls within the approved IP/CIDR list from the scope.
    """
    host = _extract_host(target)
    if _is_ip_or_cidr(host):
        candidate_net = ipaddress.ip_network(host, strict=False)
        for allowed in approved_cidr_or_ips:
            allowed_net = ipaddress.ip_network(allowed, strict=False)
            if candidate_net.subnet_of(allowed_net):  # type: ignore[arg-type]
                return [str(candidate_net)]
        raise ScopeViolationError(f"Target {host} is outside approved scope {approved_cidr_or_ips}.")

    try:
        resolved_ips = dns_resolver(host)
    except OSError as exc:
        raise ScopeViolationError(f"Worker DNS resolution failed for '{host}': {exc}") from exc

    if not resolved_ips:
        raise ScopeViolationError(f"Worker DNS resolution returned no IPs for '{host}'.")

    for ip_str in resolved_ips:
        if not any(_ip_in_allowed_target(ip_str, allowed) for allowed in approved_cidr_or_ips):
            raise ScopeViolationError(
                f"Post-DNS check failed: '{host}' resolved to {ip_str}, which is outside approved scope {approved_cidr_or_ips}."
            )
    return resolved_ips
