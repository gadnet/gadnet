from __future__ import annotations

_TIER1_CRITICAL: dict[str, tuple[str, str]] = {
    "failed_login": ("T1110", "credential-access"),
    "brute_force_attempt": ("T1110", "credential-access"),
    "port_scan_attempt": ("T1046", "discovery"),
    "port_scan_detected": ("T1046", "discovery"),
}

_C2: dict[str, tuple[str, str]] = {
    "dns_c2_beacon_suspected": ("T1071.004", "command-and-control"),
    "dns_c2_beacon_interval_suspected": ("T1071", "command-and-control"),
}

_TIER1_ADVISORY: dict[str, tuple[str, str]] = {
    "new_destination_long_session": ("T1071", "command-and-control"),
}

_TIER2_DEFAULT: tuple[str, str] = ("unknown-deviation", "behavioral")

_TIER2_DRIFT: tuple[str, str] = ("model-drift", "operational")


def lookup_technique(
    source: str | None, event_type: str | None
) -> tuple[str | None, str | None]:
    src = (source or "").strip().lower()
    etype = (event_type or "").strip().lower()

    if src == "tier1_critical":
        if etype in _TIER1_CRITICAL:
            return _TIER1_CRITICAL[etype]
        return (None, None)

    if src == "tier1_advisory":
        return _TIER1_ADVISORY.get(etype, (None, None))

    if src == "tier2_ml":
        return _TIER2_DEFAULT

    if src == "tier2_drift":
        return _TIER2_DRIFT

    if src.startswith("c2_beacon") or etype in _C2:
        return _C2.get(etype, _C2["dns_c2_beacon_suspected"])

    return (None, None)
