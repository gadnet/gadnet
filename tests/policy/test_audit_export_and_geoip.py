from __future__ import annotations

from pathlib import Path

import pytest

TPL = Path("router/api/templates")
JS = Path("router/api/static/js")


def _read(path: Path) -> str:
    if not path.exists():
        pytest.skip(f"{path} missing")
    return path.read_text(encoding="utf-8")


def test_export_controls_exist() -> None:
    template = _read(TPL / "audit_logs.html")
    assert 'id="audit-export-csv"' in template
    assert 'id="audit-export-json"' in template


def test_export_uses_the_same_filters_as_the_table() -> None:
    src = _read(JS / "audit-logs.js")
    assert "function currentFilterParams()" in src
    assert src.count("currentFilterParams()") >= 3


def test_export_pages_the_api_rather_than_dumping_one_page() -> None:
    src = _read(JS / "audit-logs.js")
    collect = src[src.index("async function collectForExport") :]
    collect = collect[: collect.index("function csvCell")]
    assert "offset" in collect and "EXPORT_PAGE" in collect


def test_export_states_when_it_hits_the_cap() -> None:
    src = _read(JS / "audit-logs.js")
    assert "truncated" in src
    assert "audit.exportTruncated" in src


def test_csv_is_injection_safe() -> None:
    src = _read(JS / "audit-logs.js")
    cell = src[src.index("function csvCell") :]
    cell = cell[: cell.index("function toCsv")]
    assert "=+" in cell or "=+\\-@" in cell or "[=+" in cell
    assert 'replace(/"/g, \'""\')' in cell


def test_mmdb_controls_exist() -> None:
    template = _read(TPL / "admin_settings.html")
    assert 'id="geoip-license-key"' in template
    assert 'id="geoip-account-id"' in template
    assert 'id="geoip-download"' in template
    assert 'id="geoip-delete"' in template
    assert 'id="geoip-mmdb-status"' in template


def test_mmdb_uses_the_geoip_family_not_geoblock() -> None:
    src = _read(JS / "admin-geoblock.js")
    assert "const GEOIP_BASE = '/admin/api/geoip'" in src
    assert "GEOIP_BASE + '/download'" in src
    assert "GEOIP_BASE + '/status'" in src
    assert "GEOIP_BASE + '/database'" in src


def test_the_copy_keeps_the_two_databases_distinct() -> None:
    template = _read(TPL / "admin_settings.html")
    assert "GeoLite2 CSV database" in template
    assert "GeoIP lookup database (MMDB)" in template
    assert "Separate from the CSV above" in template


def test_license_key_is_not_retained_after_use() -> None:
    src = _read(JS / "admin-geoblock.js")
    download = src[src.index("async function onGeoipDownload") :]
    download = download[: download.index("async function onGeoipDelete")]
    assert "keyInput.value = ''" in download
    template = _read(TPL / "admin_settings.html")
    key_field = template[template.index('id="geoip-license-key"') - 120 :][:200]
    assert 'type="password"' in key_field


def test_download_gets_a_longer_budget_than_the_default() -> None:
    src = _read(JS / "admin-geoblock.js")
    assert "timeout: 180000" in src


def test_removal_is_confirmed() -> None:
    src = _read(JS / "admin-geoblock.js")
    delete = src[src.index("async function onGeoipDelete") :]
    delete = delete[: delete.index("function init(")]
    assert "window.confirm" in delete


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("Export JSON", "Eksportuj JSON"),
        ("Download from MaxMind", "Pobierz z MaxMind"),
        ("GeoIP lookup database (MMDB)", "Baza lokalizacji GeoIP (MMDB)"),
    ],
)
def test_polish_copy_exists(source: str, expected: str) -> None:
    import gettext

    try:
        translations = gettext.translation(
            "messages", localedir="router/locale", languages=["pl"]
        )
    except FileNotFoundError:  # pragma: no cover
        pytest.skip("compiled pl catalog missing")

    assert translations.gettext(source) == expected
