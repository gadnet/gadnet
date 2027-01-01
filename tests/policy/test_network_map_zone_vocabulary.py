from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_MODULE = _ROOT / "router/api" / "static" / "js" / "network-map.js"
_HARNESS = _ROOT / "tests" / "js" / "network_map_zone_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the map"
)

_ROUTER = "aa:bb:cc:00:00:01"


@pytest.fixture(scope="module")
def cases() -> dict:
    if not _MODULE.exists():
        pytest.skip("api/static/js/network-map.js missing")
    if not _HARNESS.exists():
        pytest.skip("harness missing")
    result = subprocess.run(
        ["node", str(_HARNESS), str(_ROOT)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:500]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in payload, payload.get("loadError")
    return payload["cases"]


def test_update_renderer_does_not_throw(cases: dict) -> None:
    assert cases["does_not_throw"]["threw"] is None
    assert cases["does_not_throw"]["ruleIds"] == ["auto_aa:bb:cc:00:00:02"]


@pytest.mark.parametrize(
    "case",
    [
        "does_not_throw",
        "isolation_spelling",
        "isolated_spelling",
        "trusted_gets_auto_link",
        "auto_rule_touching_isolation_dropped",
        "explicit_block_survives",
        "no_internet_zone_gets_no_auto_link",
    ],
)
def test_no_case_raises(cases: dict, case: str) -> None:
    assert "harnessError" not in cases[case], cases[case].get("harnessError")
    assert cases[case]["threw"] is None, cases[case]["threw"]


def test_isolated_device_gets_no_auto_link_backend_spelling(cases: dict) -> None:
    assert cases["isolation_spelling"]["ruleIds"] == []


def test_isolated_device_gets_no_auto_link_legacy_spelling(cases: dict) -> None:
    assert cases["isolated_spelling"]["ruleIds"] == []


def test_ordinary_zone_still_gets_its_router_link(cases: dict) -> None:
    conns = cases["trusted_gets_auto_link"]["connections"]
    assert [c["rule_id"] for c in conns] == ["auto_aa:bb:cc:00:00:13"]
    assert conns[0]["to"] == _ROUTER
    assert conns[0]["auto"] is True


def test_auto_generated_rule_touching_isolation_is_dropped(cases: dict) -> None:
    assert cases["auto_rule_touching_isolation_dropped"]["ruleIds"] == []


def test_explicit_admin_block_rule_survives_isolation(cases: dict) -> None:
    assert cases["explicit_block_survives"]["ruleIds"] == ["admin-block"]


def test_zone_without_internet_gets_no_auto_link(cases: dict) -> None:
    assert cases["no_internet_zone_gets_no_auto_link"]["ruleIds"] == []
