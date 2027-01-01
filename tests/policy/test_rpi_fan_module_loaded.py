from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DEPLOYMENT_DIR = REPO / "scripts" / "deployment"
FAN_CONF = REPO / "router" / "system" / "modules-load.d" / "rpi-fan.conf"
PACKAGES_SH = DEPLOYMENT_DIR.parents[1] / "image" / "build-lib" / "alpine-packages.sh"


def _modules_listed(path: Path) -> list[str]:
    names = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            names.append(line.split()[0])
    return names


def _shipped_kernel_modules() -> set[str]:
    sboms = [
        (tuple(int(n) for n in m.group(1).split(".")), p)
        for p in (REPO / "artifacts").glob("sbom-alpine-*.json")
        if (m := re.fullmatch(r"sbom-alpine-(\d+(?:\.\d+)*)\.json", p.name))
    ]
    if not sboms:
        pytest.skip("full file-level Alpine SBOM is not present in this checkout")
    version, path = max(sboms)
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("bomFormat") != "CycloneDX":
        pytest.skip("available Alpine SBOM has no filesystem component inventory")
    while True:
        properties = {
            item.get("name"): item.get("value")
            for item in data.get("metadata", {}).get("properties", [])
        }
        if properties.get("gadnet:inventory-scope") != (
            "software packages; no filesystem attestation"
        ):
            break
        base = properties.get("gadnet:ota-base-release", "")
        assert re.fullmatch(r"\d+(?:\.\d+)*", base), "invalid OTA base release"
        base_version = tuple(int(n) for n in base.split("."))
        assert base_version < version, "OTA base must be older than its release"
        path = REPO / "artifacts" / f"sbom-alpine-{base}.json"
        assert path.is_file(), f"missing base image inventory: {path.name}"
        data = json.loads(path.read_text(encoding="utf-8"))
        version = base_version
    names = set()
    for comp in data.get("components", []):
        m = re.search(
            r"/lib/modules/[^/]+/kernel/.*/([^/]+)\.ko(?:\.\w+)?$", comp.get("name", "")
        )
        if m:
            names.add(m.group(1).replace("-", "_"))
    return names


def test_fan_conf_loads_pwm_fan() -> None:
    assert "pwm_fan" in {n.replace("-", "_") for n in _modules_listed(FAN_CONF)}


def test_fan_conf_names_real_kernel_modules() -> None:
    shipped = _shipped_kernel_modules()
    missing = [
        n for n in _modules_listed(FAN_CONF) if n.replace("-", "_") not in shipped
    ]
    assert (
        not missing
    ), f"rpi-fan.conf lists modules the kernel does not ship: {missing}"


def test_fan_conf_has_lf_line_endings() -> None:
    assert b"\r" not in FAN_CONF.read_bytes()


def test_image_build_installs_fan_conf() -> None:
    text = PACKAGES_SH.read_text(encoding="utf-8")
    assert re.search(
        r'cp "\$PROJECT_ROOT/router/system/modules-load\.d/rpi-fan\.conf" "\$MOUNT_DIR/etc/modules-load\.d/rpi-fan\.conf"',
        text,
    ), "alpine-packages.sh no longer installs rpi-fan.conf into the image"
    assert "pwm-fan.ko*" in text
