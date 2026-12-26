SEVERITY_WEIGHTS = {
    "critical": 40.0,
    "high": 30.0,
    "medium": 20.0,
    "low": 10.0,
    "info": 5.0,
}

CRITICALITY_WEIGHTS = {
    "critical": 10.0,
    "high": 7.0,
    "medium": 4.0,
    "low": 1.0,
}

DEFAULT_SLA_DAYS = {
    "critical": 7,
    "high": 30,
    "medium": 90,
    "low": 180,
}


def compute_priority_score(
    *,
    severity: str,
    kev_listed: bool,
    epss_score: float,
    asset_criticality: str,
) -> tuple[float, str]:
    sev_key = severity.lower()
    crit_key = asset_criticality.lower()
    sev_pts = SEVERITY_WEIGHTS.get(sev_key, 10.0)
    kev_pts = 30.0 if kev_listed else 0.0
    clamped_epss = max(0.0, min(1.0, epss_score))
    epss_pts = round(clamped_epss * 20.0, 2)
    crit_pts = CRITICALITY_WEIGHTS.get(crit_key, 4.0)

    total = round(sev_pts + kev_pts + epss_pts + crit_pts, 2)
    parts = [
        f"Severity={sev_key.capitalize()} (+{sev_pts:.0f})",
        f"CISA KEV={'listed' if kev_listed else 'no'} (+{kev_pts:.0f})",
        f"EPSS={clamped_epss:.2f} (+{epss_pts:.1f})",
        f"Asset criticality={crit_key} (+{crit_pts:.0f})",
    ]
    explanation = ", ".join(parts) + f" => {total:.1f}"
    return total, explanation
