import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(shutil.which("node") is None, reason="node required")
def test_threat_card_does_not_render_unknown_counts_as_zero():
    result = subprocess.run(
        ["node", str(ROOT / "tests/js/threat_protection_harness.js"), str(ROOT)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_threat_card_names_the_series_and_does_not_show_an_auth_percentage():
    template = (ROOT / "router/api/templates/admin_dashboard.html").read_text(
        encoding="utf-8"
    )
    start = template.index('data-card-id="security-threats"')
    end = template.index('data-card-id="recent-activity"', start)
    card = template[start:end]
    assert "Open alerts over time" in card
    assert "Failed sign-ins — rolling 24h count" in card
    assert "DNS and firewall blocks are counted separately" in card
    assert 'id="sec-auth-delta"' not in card
    assert 'id="sec-data-warning"' in card
