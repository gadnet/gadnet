import re
from typing import Any

from ...network.ports.checks import read_live_port_checks
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_OPERATION = "get_wired_port_diagnostics"
_INTERFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
_SEVERITY = {"critical": 0, "warning": 1, "info": 2, "ok": 3}
_MESSAGES = {
    ("no_wan", "warning"): (
        "Inwentaryzacja nie potwierdziła fizycznego portu WAN.",
        "The inventory could not confirm a physical WAN port.",
    ),
    ("wan_in_bridge", "critical"): (
        "Port WAN {port} należy do mostu {bridge}.",
        "WAN port {port} is attached to bridge {bridge}.",
    ),
    ("wan_separate", "ok"): (
        "Port WAN {port} nie należy do mostu.",
        "WAN port {port} is outside the bridges.",
    ),
    ("wan_cable", "ok"): ("Port WAN {port} ma sygnał.", "WAN port {port} has carrier."),
    ("wan_cable", "warning"): (
        "Port WAN {port} nie ma sygnału.",
        "WAN port {port} has no carrier.",
    ),
    ("wan_rp_filter", "warning"): (
        "Filtr ścieżki zwrotnej IPv4 na WAN jest wyłączony.",
        "IPv4 reverse-path filtering on WAN is disabled.",
    ),
    ("wan_rp_filter", "ok"): (
        "Tryb filtra ścieżki zwrotnej IPv4 na WAN — {mode}.",
        "WAN IPv4 reverse-path filtering mode — {mode}.",
    ),
    ("half_duplex", "warning"): (
        "Port {port} pracuje w półdupleksie.",
        "{port} is running at half duplex.",
    ),
    ("mtu_mismatch", "warning"): (
        "Port {port} ma MTU {mtu} B, a jego most ma MTU {bridge_mtu} B.",
        "Port {port} has MTU {mtu} B and its bridge has MTU {bridge_mtu} B.",
    ),
    ("usb2_bottleneck", "warning"): (
        "Szybki adapter {port} działa przez magistralę USB 2.0 lub wolniejszą.",
        "Fast adapter {port} is on a USB 2.0 or slower bus.",
    ),
    ("loop_blocked", "critical"): (
        "Port {port} jest w stanie blokowania na moście {bridge}.",
        "Port {port} is in the blocking state on bridge {bridge}.",
    ),
    ("loop_risk", "info"): (
        "Most {bridge} ma co najmniej dwa porty z sygnałem i wyłączone STP.",
        "Bridge {bridge} has at least two ports with carrier and STP is disabled.",
    ),
    ("ports_waiting", "warning"): (
        "Liczba portów czekających na przydzielenie roli — {count}.",
        "Ports awaiting a role — {count}.",
    ),
    ("zone_ports_flat", "warning"): (
        "W trybie płaskim są porty z zapisaną konfiguracją stref lub trunku.",
        "Some ports have saved zone or trunk settings while the router is in flat mode.",
    ),
    ("no_driver", "warning"): (
        "Wykryto adapter USB bez powiązanego sterownika sieciowego.",
        "A USB adapter was observed without a bound network driver.",
    ),
}


def _check_message(check: dict[str, Any], en: bool) -> str | None:
    labels = _MESSAGES.get((check["id"], check["severity"]))
    if labels is None:
        return None
    unknown = "unknown" if en else "nieznany"
    fields = dict.fromkeys(("port", "bridge", "count", "mtu", "bridge_mtu"), unknown)
    for key, value in check["params"].items():
        if (
            key in {"port", "bridge"}
            and isinstance(value, str)
            and _INTERFACE.fullmatch(value)
        ):
            fields[key] = value
        elif key in {"count", "mtu", "bridge_mtu"} and re.fullmatch(
            r"[0-9]{1,6}", str(value)
        ):
            fields[key] = str(value)
    if check["id"] == "wan_rp_filter":
        modes = {1: ("ścisły", "strict"), 2: ("luźny", "loose")}
        fields["mode"] = modes.get(check["params"].get("mode"), (unknown, unknown))[en]
    return labels[en].format_map(fields)


async def wired_port_diagnostics_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    found = await optional_read(read_live_port_checks(), timeout=0.9)
    observations: list[dict[str, str]] = []
    if found is not None:
        for check in sorted(found, key=lambda row: _SEVERITY.get(row["severity"], 4)):
            line = _check_message(check, en)
            if line is not None:
                observations.append(
                    {"id": check["id"], "severity": check["severity"], "summary": line}
                )
    actionable = [
        item["summary"]
        for item in observations
        if item["severity"] in {"critical", "warning"}
    ]
    lines = []
    if not observations:
        lines.append(
            "The port checks did not return usable observations."
            if en
            else "Kontrole portów nie zwróciły potwierdzonych obserwacji."
        )
    elif not actionable:
        lines.append(
            "The observed port checks raised no warnings."
            if en
            else "W odczytanych kontrolach portów nie ma ostrzeżeń."
        )
        lines.extend(item["summary"] for item in observations[:4])
    else:
        lines.extend(actionable[:4])
    lines.append(
        "Open Best practices under Network ports for the full check list."
        if en
        else "Pełną listę kontroli znajdziesz w Portach sieciowych, w sekcji Dobre praktyki."
    )
    message = "\n".join(lines)
    return ExecutionResult(
        action=_OPERATION,
        success=bool(observations),
        message=message,
        speech_text=message,
        details={"checks": observations, "issues": len(actionable)},
    )
