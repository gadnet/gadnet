from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_HARNESS = _ROOT / "tests" / "js" / "connection_rules_render_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to run the page script"
)


def _run(search: str = "") -> dict:
    proc = subprocess.run(
        ["node", str(_HARNESS), str(_ROOT)],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "CR_SEARCH": search},
    )
    assert proc.returncode == 0, f"harness failed: {proc.stderr[-2000:]}"
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert "error" not in out, out["error"]
    return out


@pytest.fixture(scope="module")
def rendered() -> dict:
    return _run()


def test_action_comes_from_the_firewall_verdict(rendered):
    rows = rendered["rows"]
    assert rows["allow"]["action"] == {"tone": "green", "text": "Allow"}
    assert rows["see"]["action"] == {"tone": "red", "text": "Block"}
    assert rows["log"]["action"] == {"tone": "gray", "text": "Log only"}


def test_cached_rule_without_verdict_maps_like_the_backend(rendered):
    assert rendered["rows"]["legacy-log"]["action"]["text"] == "Log only"


def test_type_the_firewall_cannot_express_says_so(rendered):
    assert rendered["rows"]["see"]["fallbackNote"] is True
    assert rendered["rows"]["allow"]["fallbackNote"] is False


def test_status_reports_enforcement(rendered):
    rows = rendered["rows"]
    assert rows["allow"]["status"]["text"] == "Enforced"
    assert rows["off"]["status"] == {"tone": "red", "text": "Not enforced"}
    assert rows["peer"]["status"] == {"tone": "yellow", "text": "Partly enforced"}


def test_counters_follow_the_verdicts(rendered):
    stats = rendered["stats"]
    assert (stats["total"], stats["allow"], stats["block"]) == (6, 1, 3)
    assert stats["unenforced"] == 2
    assert stats["attention"] is True
    assert rendered["loadingHidden"] is True


def test_device_link_from_active_sessions_filters_the_list():
    out = _run("?device=aa:00:00:00:00:05")
    assert out["search"] == "aa:00:00:00:00:05"
    assert list(out["rows"]) == ["peer"]
