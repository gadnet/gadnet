from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_BASE = _ROOT / "router" / "system" / "init.d" / "iptables-base"
_E2E = _ROOT / "scripts" / "dev" / "nft-e2e-netns.sh"

_NFT_TAG = re.compile(r"^\s*_ibn[46]\s+\S+\s+([a-z0-9_]+)\s")


def _text() -> str:
    return _BASE.read_text(encoding="utf-8")


def _tags(pattern: re.Pattern[str]) -> set[str]:
    return {
        next(g for g in m.groups() if g)
        for ln in _text().splitlines()
        if (m := pattern.match(ln))
    }


_SKELETON_OWNED = {"v4fwd_018", "v6fwd_015"}


def test_nft_rules_are_rendered_without_legacy_iptables_start() -> None:
    tags = _tags(_NFT_TAG)
    assert any(t.startswith("v4in_") for t in tags)
    assert any(t.startswith("v4fwd_") for t in tags)
    assert any(t.startswith("v6in_") for t in tags)
    assert any(t.startswith("v6fwd_") for t in tags)
    assert not (_SKELETON_OWNED & tags)
    start = _text().split("\nstart() {", 1)[1].split("\n}\n", 1)[0]
    assert "iptables -P" not in start
    assert "iptables -A" not in start


def test_nft_log_prefixes_are_present() -> None:
    nft = set(re.findall(r'log prefix "([^"]+)"', _text()))
    required = {
        "GADNET_ADMIN_DROP: ",
        "IPT-INPUT-DROP: ",
        "IPT-FORWARD-DROP: ",
        "IP6T-FORWARD-DROP: ",
        "IPT-BOGON-DROP: ",
    }
    assert required <= nft, sorted(required - nft)


def test_base_forward_does_not_end_the_forward_chain() -> None:
    body = _text().split("_ib_nft_render() {", 1)[1]
    nft_part = body.split("\n}\n", 1)[0]
    assert "$F v4fwd_018" not in nft_part and "$F v6fwd_015" not in nft_part
    assert "'jump LOG_FORWARD_DROP'" not in nft_part


def test_start_decides_and_records_the_engine_before_any_rule() -> None:
    text = _text()
    start = text.index("\nstart() {")
    decide = text.index("engine=$(_ib_decide_engine)", start)
    record = text.index('_ib_record_engine "$engine"', start)
    apply_nft = text.index("_ib_start_nft", start)
    assert decide < record < apply_nft
    body = text.split("_ib_decide_engine() {", 1)[1].split("\n}\n", 1)[0]
    assert "firewall_backend_decide" in body
    assert "firewall_backend_marker" not in body


def test_init_script_has_no_crlf() -> None:
    assert b"\r" not in _BASE.read_bytes()
    assert b"\r" not in _E2E.read_bytes()


def test_boot_dns_clients_use_configured_bridges(tmp_path: Path) -> None:
    if not shutil.which("jq"):
        pytest.skip("jq required for the production zone directory reader")
    for index, iface in enumerate(
        ("client-lab", "raw-uplink", "bad\nunknown-net", "client-lab")
    ):
        (tmp_path / f"zone{index}.json").write_text(json.dumps({"bridge_name": iface}))
    start = _text().index("_ib_dns_client_ifaces() {")
    helper = _text()[start:].split("\n}\n", 1)[0] + "\n}\n"
    listed = subprocess.check_output(
        ["sh", "-c", helper + "_ib_dns_client_ifaces"],
        env={
            **os.environ,
            "BR_LAN_NAME": "br-home",
            "WAN_IFACE": "",
            "WAN_RAW_IFACE": "raw-uplink",
            "WAN_STANDBY_DEVS": "br-guest",
            "ZONES_CONFIG_DIR": str(tmp_path),
        },
        text=True,
    ).splitlines()
    assert "br-home" in listed
    assert listed.count("client-lab") == 1
    assert {"raw-uplink", "br-guest", "unknown-net", "bad"}.isdisjoint(listed)


def test_dns_guard_is_rendered_in_nft_transaction() -> None:
    text = _text()
    renderer = text.split("_ib_nft_render() {", 1)[1].split("\n}\n", 1)[0]
    assert "_ib_dns_guard_nft || return 1" in renderer


def test_mss_clamp_runs_where_no_accept_can_skip_it() -> None:
    text = _text()
    for tag in ("v4fwd_015", "v6fwd_014"):
        assert re.search(rf"^\s*_ibn[46] \$MC {tag} ", text, re.MULTILINE), tag
    assert "MC=GADNET_MSS_CLAMP" in text
    assert "grep -q '^add chain inet gadnet GADNET_MSS_CLAMP$'" in text


def _docker_ready() -> bool:
    if not shutil.which("docker") or not shutil.which("sh"):
        return False
    try:
        return (
            subprocess.run(
                ["docker", "info"], capture_output=True, timeout=20, check=False
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


@pytest.mark.e2e
@pytest.mark.slow
def test_e2e_netns() -> None:
    if not _docker_ready():
        pytest.skip("docker not available")
    proc = subprocess.run(
        ["sh", str(_E2E)],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout[-6000:] + proc.stderr[-2000:]
    assert "FAIL: 0" in proc.stdout


def test_ndp_is_limited_per_source_and_mld_is_accepted() -> None:
    text = _text()
    for tag in ("v6in_023", "v6in_024", "v6in_025", "v6in_026"):
        nft = [ln for ln in text.splitlines() if f"$I {tag} " in ln]
        assert len(nft) == 1 and "meter ndp6_" in nft[0] and "ip6 saddr" in nft[0]
    nft_mld = [ln for ln in text.splitlines() if "$I v6in_mld " in ln]
    assert len(nft_mld) == 1 and "mld2-listener-report" in nft_mld[0]
