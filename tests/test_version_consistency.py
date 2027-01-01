from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SYSTEM_CONF = _REPO_ROOT / "config" / "system.conf"
_PYPROJECT = _REPO_ROOT / "config" / "pyproject.toml"
_SW_JS = _REPO_ROOT / "router/api" / "static" / "sw.js"

_SEMVER = re.compile(r"^\d+\.\d+\.\d+$")


def _conf_value(key: str) -> str | None:
    pattern = re.compile(rf"^\s*(?:export\s+)?{re.escape(key)}=(.*)$")
    for raw in _SYSTEM_CONF.read_text(encoding="utf-8").splitlines():
        m = pattern.match(raw)
        if not m:
            continue
        value = m.group(1).strip()
        if value[:1] in ("'", '"'):
            quote = value[0]
            end = value.find(quote, 1)
            return value[1:end] if end != -1 else value[1:]
        return value.split(" #", 1)[0].strip()
    return None


def test_system_conf_declares_both_version_keys() -> None:
    backend = _conf_value("GADNET_VERSION")
    frontend = _conf_value("GADNET_FRONTEND_VERSION")
    assert backend and _SEMVER.match(backend), f"bad GADNET_VERSION: {backend!r}"
    assert frontend and _SEMVER.match(
        frontend
    ), f"bad GADNET_FRONTEND_VERSION: {frontend!r}"


def test_backend_version_matches_system_conf() -> None:
    import api
    from api.version import BACKEND_VERSION

    assert _conf_value("GADNET_VERSION") == BACKEND_VERSION
    assert api.__version__ == BACKEND_VERSION


def test_frontend_version_matches_system_conf() -> None:
    from api.core.config import PWAConfig
    from api.version import FRONTEND_VERSION

    assert _conf_value("GADNET_FRONTEND_VERSION") == FRONTEND_VERSION
    assert PWAConfig().APP_VERSION == FRONTEND_VERSION


def test_pyproject_version_in_lockstep_with_system_conf() -> None:
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    pyproject_version = data["project"]["version"]
    assert pyproject_version == _conf_value("GADNET_VERSION"), (
        "config/pyproject.toml [project].version drifted from GADNET_VERSION in "
        "config/system.conf — bump them together."
    )


def test_asset_version_is_frontend_axis() -> None:
    from api.i18n import _ASSET_VERSION
    from api.version import FRONTEND_VERSION

    assert _ASSET_VERSION == FRONTEND_VERSION or _ASSET_VERSION.startswith(
        f"{FRONTEND_VERSION}-"
    )


def test_sw_cache_version_folds_into_frontend_version() -> None:
    from api.i18n import _ASSET_VERSION

    src = _SW_JS.read_text(encoding="utf-8")
    assert "{{ SW_CACHE_VERSION }}" in src
    assert not re.search(
        r"__SW_VERSION\s*\|\|\s*'\d+\.\d+\.\d+'", src
    ), "sw.js still pins a hardcoded CACHE_VERSION literal"

    served = src.replace("{{ SW_CACHE_VERSION }}", _ASSET_VERSION)
    assert f"'{_ASSET_VERSION}'" in served


@pytest.mark.parametrize(
    ("path", "needle"),
    [
        ("router/api/network/monitor.py", "v1.0.0"),
        ("router/api/network/captive_portal/http_app.py", 'version="1.0.0"'),
        ("router/api/network/captive_portal/portal.py", 'version="1.0.0"'),
        ("router/api/static/js/config.js", "VERSION: '1.0.0'"),
        ("router/api/static/js/core/lazy-loader.js", "return '1.0.1'"),
        ("router/api/static/mock/dashboard-stats.json", '"app_version": "1.0.0"'),
    ],
)
def test_no_residual_hardcoded_version_literals(path: str, needle: str) -> None:
    src = (_REPO_ROOT / path).read_text(encoding="utf-8")
    assert needle not in src, f"{path} still contains stale version literal {needle!r}"


@pytest.mark.parametrize(
    ("path", "regex", "conf_key"),
    [
        (
            "router/api/version.py",
            r'_DEFAULT_VERSION\s*=\s*"([\d.]+)"',
            "GADNET_VERSION",
        ),
        (
            "router/api/core/config.py",
            r'_get_system_value\(\s*"GADNET_FRONTEND_VERSION"\s*,\s*"([\d.]+)"',
            "GADNET_FRONTEND_VERSION",
        ),
    ],
)
def test_fallback_literals_match_system_conf(
    path: str, regex: str, conf_key: str
) -> None:
    src = (_REPO_ROOT / path).read_text(encoding="utf-8")
    m = re.search(regex, src)
    assert m, f"fallback literal not found in {path} (regex drifted?)"
    assert m.group(1) == _conf_value(conf_key), (
        f"{path} fallback {m.group(1)!r} drifted from {conf_key} in system.conf — "
        "bump the fallback together with system.conf."
    )


def test_frontend_surfaces_do_not_have_numeric_version_fallbacks() -> None:
    config = (_REPO_ROOT / "router/api/static/js/config.js").read_text(encoding="utf-8")
    base = (_REPO_ROOT / "router/api/templates/base.html").read_text(encoding="utf-8")
    assert re.search(r"\.content\)\s*\|\|\s*''", config)
    assert re.search(r"frontend_version\s*\|\s*default\(''\)", base)
