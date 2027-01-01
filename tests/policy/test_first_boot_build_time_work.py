from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEPLOY = REPO / "scripts" / "deployment"
BUILD_LIB = DEPLOY.parents[1] / "image" / "build-lib"
INITD = REPO / "router" / "system" / "init.d"
FIRST_BOOT = DEPLOY.parents[1] / "router" / "system" / "first-boot"
SYSTEM_CONF = REPO / "config" / "system.conf"
PYTHON_ENV_SH = REPO / "scripts" / "lib" / "python-env.sh"

PYCACHE_PREFIX = "/var/cache/gadnet/pycache"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_lbu_list_seed_excludes_the_venv() -> None:
    text = _read(BUILD_LIB / "image-finalize.sh")
    assert "'-opt/gadnet/venv'" in text


def test_stage1_guard_excludes_the_venv_on_older_images() -> None:
    text = _read(FIRST_BOOT / "lib" / "lbu" / "finalization.sh")
    assert 'venv_exclude="-opt/gadnet/venv"' in text
    code = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    assert "/opt/gadnet/.venv" not in code, "dead .venv trim code must stay gone"


def test_stage1_pycache_sweep_leaves_the_venv_alone() -> None:
    text = _read(FIRST_BOOT / "lib" / "lbu" / "finalization.sh")
    assert 'find /opt/gadnet -type d -name "__pycache__"' not in text
    assert (
        'find /opt/gadnet/api /opt/gadnet/scripts -type d -name "__pycache__"' in text
    )


def test_lbu_hook_estimate_discounts_the_excluded_venv() -> None:
    text = _read(
        REPO / "router" / "system" / "lbu-hooks" / "99-verify-critical-files.sh"
    )
    assert "lbu-size.sh" in text
    assert "lbu_estimate_kb /etc/apk/protected_paths.d/lbu.list" in text
    assert "/var/lib/redis /opt/gadnet)" in text, "/opt/gadnet must be a measured root"


def test_system_conf_declares_the_prefix() -> None:
    conf = _read(SYSTEM_CONF)
    assert f'export PYTHON_PYCACHE_PREFIX="{PYCACHE_PREFIX}"' in conf


def test_python_env_helper_exports_the_prefix_with_the_same_default() -> None:
    text = _read(PYTHON_ENV_SH)
    assert text.startswith("#!/bin/sh")
    assert f': "${{PYTHON_PYCACHE_PREFIX:={PYCACHE_PREFIX}}}"' in text
    assert "export PYTHONPYCACHEPREFIX" in text


def test_every_python_service_passes_the_prefix_and_owns_the_directory() -> None:
    for name in (
        "gadnet",
        "gadnet-worker",
        "gadnet-enforcer",
        "gadnet-browser-gateway",
    ):
        text = _read(INITD / name)
        assert (
            '--env PYTHONPYCACHEPREFIX="${PYTHON_PYCACHE_PREFIX:-/var/cache/gadnet/pycache}"'
            in text
        ), name
        assert re.search(
            r'checkpath -d -m 02775 -o "\$\{GADNET_USER\}:\$\{GADNET_GROUP\}" '
            r'"\$\{PYTHON_PYCACHE_PREFIX:-/var/cache/gadnet/pycache\}"',
            text,
        ), name


def test_root_side_venv_callers_source_the_helper() -> None:
    for rel in (
        FIRST_BOOT / "boot-display-start.sh",
        FIRST_BOOT / "first-boot-stage1.sh",
        FIRST_BOOT / "lib" / "apps" / "python-app.sh",
        REPO / "router/scripts/maintenance/runtime/check-active-sessions.sh",
    ):
        assert "scripts/lib/python-env.sh" in _read(rel), rel.name


def test_build_precompiles_into_the_prefix_for_every_import_root() -> None:
    text = _read(BUILD_LIB / "python-packages.sh")
    assert 'PYTHONPYCACHEPREFIX="$pycache_prefix"' in text
    assert "-m compileall" in text
    assert "site.getsitepackages()" in text
    assert 'sysconfig.get_paths()["stdlib"]' in text
    assert "$GADNET_HOME/api $GADNET_HOME/scripts" in text
    assert "bytecode precompilation produced nothing" in text


def test_stage1_hands_the_cache_tree_to_the_service_account() -> None:
    text = _read(FIRST_BOOT / "lib" / "apps" / "users.sh")
    assert 'chown -R gadnet:gadnet "$_pycache"' in text


def test_build_enrols_stock_modules_service_in_boot() -> None:
    text = _read(BUILD_LIB / "gadnet-install.sh")
    assert "rc-update add modules boot" in text
    assert 'etc/runlevels/boot/modules"' in text
    assert (
        "modules"
        in _read(BUILD_LIB / "verification.sh")
        .split("local boot_services=")[1]
        .split(")")[0]
    )


def test_build_ships_wifi_modules_load_conf() -> None:
    text = _read(BUILD_LIB / "alpine-packages.sh")
    assert 'modules-load.d/wifi.conf" "$MOUNT_DIR/etc/modules-load.d/wifi.conf"' in text
    template = _read(REPO / "router" / "system" / "modules-load.d" / "wifi.conf")
    for mod in ("cfg80211", "brcmutil", "brcmfmac"):
        assert re.search(rf"^{mod}\s*$", template, re.MULTILINE), mod


def test_load_bridge_modules_keeps_its_ordering_and_no_need_on_modules() -> None:
    text = _read(INITD / "load-bridge-modules")
    depend = text[text.index("depend()") : text.index("}", text.index("depend()"))]
    depend_code = "\n".join(
        line for line in depend.splitlines() if not line.lstrip().startswith("#")
    )
    assert "before sysctl" in depend_code
    assert not re.search(r"^\s*need\b.*\bmodules\b", depend_code, re.MULTILINE)
    assert "No 'modules' OpenRC service exists" not in text
