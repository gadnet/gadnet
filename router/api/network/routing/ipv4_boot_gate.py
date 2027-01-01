import stat
from pathlib import Path

from ..packet_router import get_packet_router
from .vpn_restore import _read_ip

_INSTALL_MARKER = Path("/run/gadnet-ipv4-boot-gate")
_GATE_ARGS = ("pref", "1", "not", "iif", "lo", "prohibit", "protocol", "242")


def _gate_installed_at_boot() -> bool:
    try:
        info = _INSTALL_MARKER.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError("Untrusted IPv4 boot gate marker")
    return True


def _is_gate(row: dict) -> bool:
    return (
        row.get("priority") == 1
        and row.get("src") == "all"
        and "not" in row
        and (row["not"] is None or row["not"] is True)
        and row.get("iif") == "lo"
        and str(row.get("action")) in {"8", "prohibit"}
        and str(row.get("protocol")) == "242"
        and row.keys() <= {"priority", "src", "not", "iif", "action", "protocol"}
    )


async def release_ipv4_boot_gate(*, vpn_verified: bool, zones_verified: bool) -> bool:
    if not _gate_installed_at_boot():
        return False

    priority_rules = await _read_ip("-N", "-j", "-4", "rule", "show", "pref", "1")
    if not priority_rules:
        return True
    if len(priority_rules) != 1 or not _is_gate(priority_rules[0]):
        raise RuntimeError("Unexpected IPv4 rule at boot gate priority")
    if not vpn_verified or not zones_verified:
        raise RuntimeError(
            "IPv4 boot gate retained because VPN or zone policy is unconfirmed"
        )

    await get_packet_router()._execute_command(["ip", "-4", "rule", "del", *_GATE_ARGS])
    if await _read_ip("-N", "-j", "-4", "rule", "show", "pref", "1"):
        raise RuntimeError("IPv4 boot gate release could not be verified")
    return True
