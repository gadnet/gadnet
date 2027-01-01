import shutil
import subprocess
from pathlib import Path

import pytest
from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parents[2]


def test_aura_preserves_status_and_freshness(tmp_path):
    if not shutil.which("node"):
        pytest.skip("node is required")
    environment = Environment(
        loader=FileSystemLoader(ROOT / "router/api/templates"),
        autoescape=True,
    )
    environment.globals.update(
        _=lambda label: label,
        asset_version="test",
        current_locale=lambda: "en",
    )
    html = tmp_path / "dashboard.html"
    html.write_text(
        environment.get_template("admin_dashboard_aura.html").render(
            aura_live=True, current_page="dashboard", host_versions={}
        ),
        encoding="utf-8",
    )
    result = subprocess.run(
        ["node", str(ROOT / "tests/js/dashboard_aura_live_harness.cjs"), str(html)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    if result.returncode == 77:
        pytest.skip("jsdom is required")
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("aura_live", [True, False], ids=["live", "preview"])
def test_aura_dashboard_renders_logo_only_in_left_menu(aura_live):
    environment = Environment(
        loader=FileSystemLoader(ROOT / "router/api/templates"),
        autoescape=True,
    )
    environment.globals.update(
        _=lambda label: label,
        asset_version="test",
        current_locale=lambda: "en",
    )
    rendered = environment.get_template("admin_dashboard_aura.html").render(
        aura_live=aura_live, current_page="dashboard", host_versions={}
    )
    header_section = rendered.split('<header class="aura-header">', 1)[1].split(
        "</header>", 1
    )[0]
    assert "aura-home-logo" not in rendered
    assert "aura-header-left" not in rendered
    assert "gadnet-logo" not in header_section
    if aura_live:
        assert 'class="sidebar-brand"' in rendered
        assert "/static/images/gadnet-logo.webp" in rendered
    else:
        assert 'class="aura-drawer-logo"' in rendered
        assert "/static/images/gadnet-logo.webp" in rendered
