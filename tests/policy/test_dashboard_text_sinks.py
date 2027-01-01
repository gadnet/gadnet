from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_HARNESS = _ROOT / "tests" / "js" / "dashboard_text_sink_harness.js"
_JS = _ROOT / "router/api" / "static" / "js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the dashboard"
)


@pytest.fixture(scope="module")
def cases() -> dict:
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


def test_cpu_temp_fallback_is_not_entity_encoded(cases: dict) -> None:
    pl = cases["polish_temp_fallback_is_not_entity_encoded"]
    en = cases["english_temp_fallback_is_not_entity_encoded"]
    assert pl["ok"], f"Polish CPU-temp fallback rendered as {pl['out']!r}"
    assert not pl["hasEntity"]
    assert en["ok"], f"English CPU-temp fallback rendered as {en['out']!r}"


def test_a_real_temperature_still_renders(cases: dict) -> None:
    assert cases["real_temperature_survives"]["ok"]


def test_slashes_and_ampersands_survive(cases: dict) -> None:
    assert cases["cidr_is_not_entity_encoded"]["ok"]
    assert cases["ampersand_is_not_double_written"]["ok"]


def test_zero_is_rendered_rather_than_blanked(cases: dict) -> None:
    assert cases["zero_is_rendered_not_blanked"]["ok"]


def test_nullish_still_renders_empty(cases: dict) -> None:
    assert cases["nullish_still_renders_empty"]["ok"]


def test_markup_reaches_the_text_node_verbatim(cases: dict) -> None:
    assert cases["markup_is_inert_in_a_text_node"]["verbatim"]


def test_no_escaped_value_is_assigned_to_a_text_sink() -> None:
    import re

    direct = re.compile(
        r"(?:textContent|innerText)\s*=[^;]{0,200}?escapeHtml\s*\("
        r"|createTextNode\s*\(\s*(?:HTMLSecurity\.)?escapeHtml\s*\(",
        re.DOTALL,
    )
    assigned = re.compile(
        r"(?:const|let|var)\s+(\w+)\s*=\s*(?:HTMLSecurity\.)?escapeHtml\s*\("
    )

    offenders = []
    for path in sorted(_JS.rglob("*.js")):
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = path.relative_to(_ROOT)

        for match in direct.finditer(text):
            offenders.append(f"{rel}:{text.count(chr(10), 0, match.start()) + 1}")

        for name in sorted(set(assigned.findall(text))):
            quoted = re.escape(name)
            via = re.compile(
                rf"(?:textContent|innerText)\s*=\s*{quoted}\s*;"
                rf"|createTextNode\s*\(\s*{quoted}\s*\)"
            )
            for match in via.finditer(text):
                line = text.count(chr(10), 0, match.start()) + 1
                offenders.append(f"{rel}:{line} (via {name})")

    assert not offenders, (
        "escapeHtml() feeding a text-node sink renders the entity literally; "
        "escape only for innerHTML. Offenders: " + ", ".join(offenders)
    )
