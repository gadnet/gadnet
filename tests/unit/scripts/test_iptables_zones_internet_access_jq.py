from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[3]
    / "router"
    / "system"
    / "init.d"
    / "iptables-zones"
)

_FILTER_RE = re.compile(r"jq -e?r '([^']*internet_access[^']*)'")


def _filters() -> list[str]:
    found = _FILTER_RE.findall(SCRIPT.read_text(encoding="utf-8"))
    assert found, "no jq filter reading internet_access found"
    return found


def _run_jq(jq: str, flt: str, doc: str) -> str:
    return subprocess.run(
        [jq, "-r", flt], input=doc, capture_output=True, text=True, check=True
    ).stdout.strip()


@pytest.mark.parametrize(
    ("doc", "expected"),
    [
        ('{"internet_access": false}', "false"),
        ('{"internet_access": true}', "true"),
        ('{"internet_access": "false"}', "false"),
        ("{}", "true"),
        ('{"internet_access": null}', "true"),
    ],
)
def test_internet_access_filter(doc: str, expected: str) -> None:
    jq = shutil.which("jq")
    if not jq:
        pytest.skip("jq not installed")
    zone = {"zone_id": "guest", "subnet": "192.0.2.0/24", "bridge_name": "br-test"}
    zone.update(json.loads(doc))
    for flt in _filters():
        result = _run_jq(jq, flt, json.dumps(zone))
        if "@tsv" in flt:
            result = result.split("\t")[2]
        assert result == expected, flt


def test_no_alternative_operator_on_a_boolean() -> None:
    for flt in _filters():
        assert "//" not in flt, flt
