import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(shutil.which("node") is None, reason="node required")
def test_policy_and_dns_forms_keep_values_and_explain_empty_choices():
    result = subprocess.run(
        ["node", str(ROOT / "tests/js/session_policy_dns_forms_harness.js"), str(ROOT)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["policyZones"] == ["trusted"]
    assert data["otherZones"] == ["admin", "trusted"]
    assert data["empty"] == {
        "text": "No options available",
        "disabled": True,
        "value": "",
    }
    assert data["chosen"] == {"count": 1, "selected": True}
    assert data["edited"]["timeout_minutes"] == 30
    assert data["edited"]["require_reauthentication"] is False
    assert data["edited"]["schedule"]["monday"] == [{"start": "08:00", "end": "16:00"}]
    assert data["edited"]["calendar_restrictions"]["holiday_calendar"] == "PL"
    assert "schedule" not in data["fresh"]
    assert "calendar_restrictions" not in data["fresh"]
