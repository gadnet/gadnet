from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]


def test_mark_admin_configured_defers_zones_without_typeerror(monkeypatch):
    from api.network.wireless import setup_ap as setup_ap_mod

    mgr = setup_ap_mod.SetupAPManager.__new__(setup_ap_mod.SetupAPManager)

    async def _fake_mark_admin_flag(_username: str) -> bool:
        return True

    created: list[str] = []

    async def _fake_create_zones(username: str) -> None:
        created.append(username)

    monkeypatch.setattr(mgr, "_mark_admin_flag", _fake_mark_admin_flag, raising=False)
    monkeypatch.setattr(
        mgr, "_create_zones_background", _fake_create_zones, raising=False
    )

    async def _run() -> None:
        await mgr.mark_admin_configured("admin", defer_zones=True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

    asyncio.run(_run())

    assert created == ["admin"], (
        "deferred zone creation never ran; spawn_bg likely raised before "
        "scheduling the coroutine"
    )


_DHCP_DNS_SH = (
    _REPO / "router" / "system" / "first-boot" / "lib" / "network" / "dhcp-dns.sh"
)

_SETUP_BLOCK_START = "cat >> /etc/dnsmasq.conf << EOF_CAPTIVE"
_SETUP_BLOCK_END = "EOF_CAPTIVE"


def _setup_mode_address_domains() -> set[str]:
    text = _DHCP_DNS_SH.read_text(encoding="utf-8")
    start = text.index(_SETUP_BLOCK_START) + len(_SETUP_BLOCK_START)
    end = text.index("\n" + _SETUP_BLOCK_END, start)
    block = text[start:end]

    domains: set[str] = set()
    for line in block.split("\n"):
        line = line.strip()
        if not line.startswith("address=/"):
            continue
        host = line[len("address=/") :].split("/", 1)[0]
        if host:
            domains.add(host)
    return domains


def test_setup_block_parse_finds_both_address_blocks():
    domains = _setup_mode_address_domains()
    assert "www.msftconnecttest.com" in domains
    assert "ocsp.digicert.com" in domains
    assert len(domains) >= 15, sorted(domains)


def test_every_setup_address_override_is_scrubbed_after_admin():
    from api.network.wireless.setup_ap import SetupAPManager

    written = _setup_mode_address_domains()
    scrubbed = set(SetupAPManager._SETUP_DNS_OVERRIDE_DOMAINS)

    missing = written - scrubbed
    assert not missing, (
        "dhcp-dns.sh pins these in setup mode but nothing removes them after "
        f"admin registration: {sorted(missing)}"
    )


def test_revocation_endpoints_are_explicitly_scrubbed():
    from api.network.wireless.setup_ap import SetupAPManager

    scrubbed = set(SetupAPManager._SETUP_DNS_OVERRIDE_DOMAINS)
    for host in (
        "ocsp.digicert.com",
        "crl3.digicert.com",
        "crl4.digicert.com",
        "ctldl.windowsupdate.com",
    ):
        assert host in scrubbed, f"{host} would stay NXDOMAIN after setup"


def test_get_mac_from_ip_handles_tuple_return(monkeypatch):
    from api.infrastructure.system import subprocess_manager
    from api.network import utilities

    arp_table = (
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.76     0x1         0x2         08:be:ac:00:53:87     *        br-lan\n"
    )

    async def _fake_run(cmd, timeout=30.0, input_data=None, **kwargs):
        return (0, arp_table.encode("utf-8"), b"")

    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", _fake_run)

    mac = asyncio.run(utilities.get_mac_from_ip("192.168.1.76"))
    assert mac is not None, "ARP fallback returned None for a present entry"
    assert mac.lower() == "08:be:ac:00:53:87"


def test_no_tuple_return_treated_as_object():
    import ast

    offenders: list[str] = []
    for path in (_REPO / "router/api").rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:
            continue

        bound: set[str] = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            value = node.value
            if isinstance(value, ast.Await):
                value = value.value
            if not isinstance(value, ast.Call):
                continue
            name = getattr(value.func, "id", None) or getattr(value.func, "attr", None)
            if name != "run_command_with_timeout":
                continue
            for target in node.targets:
                if isinstance(target, ast.Name):
                    bound.add(target.id)

        if not bound:
            continue
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id in bound
                and node.attr in {"returncode", "stdout", "stderr"}
            ):
                rel = path.relative_to(_REPO).as_posix()
                offenders.append(f"{rel}:{node.lineno} .{node.attr}")

    assert not offenders, (
        "run_command_with_timeout returns tuple[int, bytes, bytes]; "
        f"these treat it as an object: {sorted(set(offenders))}"
    )


def test_denied_lease_path_warns_once(monkeypatch, caplog):
    import logging

    from api.infrastructure.system import privileged
    from api.network.infrastructure import lease_lookup

    lease_lookup.clear_lease_cache()

    calls: list[str] = []

    async def _always_denied(path: str):
        calls.append(path)
        raise privileged.PrivilegedOperationError(
            "read",
            1,
            f"gadnet-priv: validate_path: '{path}' (canonical '{path}') not in allowed directories",
        )

    monkeypatch.setattr(privileged, "priv_read_async", _always_denied)

    async def _run():
        for _ in range(25):
            await lease_lookup.read_lease_file("/var/lib/misc/dnsmasq.leases")

    with caplog.at_level(logging.WARNING):
        asyncio.run(_run())

    assert len(calls) == 1, (
        f"privileged helper invoked {len(calls)}x for a permanently refused "
        "path; expected exactly 1"
    )

    warnings = [
        r
        for r in caplog.records
        if r.levelno >= logging.WARNING and "allowlist" in r.getMessage()
    ]
    assert len(warnings) <= 1, f"expected at most one warning, got {len(warnings)}"

    lease_lookup.clear_lease_cache()


def test_clear_lease_cache_resets_denials(monkeypatch):
    from api.network.infrastructure import lease_lookup

    lease_lookup._denied_paths.add("/var/lib/misc/dnsmasq.leases")
    lease_lookup.clear_lease_cache()
    assert not lease_lookup._denied_paths


def test_clock_step_timeout_allows_source_selection():
    conf = (_REPO / "config" / "system.conf").read_text(encoding="utf-8")
    m = re.search(r'^export CLOCK_STEP_TIMEOUT="(\d+)"', conf, re.MULTILINE)
    assert m, "CLOCK_STEP_TIMEOUT missing from system.conf (rule 50)"
    assert int(m.group(1)) >= 30, (
        "budget too tight for cold-boot source selection "
        f"(got {m.group(1)}s, device needed >9s plus margin)"
    )


def test_core_sh_fallback_tracks_system_conf():
    core_sh = (
        _REPO
        / "router"
        / "system"
        / "first-boot"
        / "lib"
        / "services"
        / "startup"
        / "core.sh"
    ).read_text(encoding="utf-8")
    m = re.search(r"\$\{CLOCK_STEP_TIMEOUT:-(\d+)\}", core_sh)
    assert m, "core.sh no longer reads CLOCK_STEP_TIMEOUT"
    assert int(m.group(1)) >= 30, f"core.sh fallback still {m.group(1)}s"


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-v"])
