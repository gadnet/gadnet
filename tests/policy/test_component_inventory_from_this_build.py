from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
RPI_LIB = REPO / "image/build-lib/rpi-configuration.sh"
BUILD = REPO / "image/build-alpine-image.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or os.name == "nt", reason="needs bash"
)

VERSION = "9.9.9"


def _inventory(*purls: str, generated: str = "2026-09-24T00:00:00Z") -> str:
    return json.dumps(
        {
            "version": VERSION,
            "generated": generated,
            "components": [
                {
                    "purl": p,
                    "name": p,
                    "version": "1",
                    "type": "library",
                    "surface": "alpine",
                }
                for p in purls
            ],
        }
    )


def _run(tmp_path: Path, script: str, **env: str) -> subprocess.CompletedProcess:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    (bindir / "mountpoint").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    (bindir / "mountpoint").chmod(0o755)
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(exist_ok=True)
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir(exist_ok=True)
    build = tmp_path / "build"
    build.mkdir(exist_ok=True)
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)

    prelude = f"""
set -euo pipefail
log()   {{ echo "LOG $*"; }}
info()  {{ echo "INFO $*"; }}
warn()  {{ echo "WARN $*"; }}
error() {{ echo "ERROR $*"; }}
_sbom_project_version()   {{ printf '%s' '{VERSION}'; }}
_sbom_source_date_epoch() {{ printf '%s' 1700000000; }}
generate_sbom_alpine_pre_unmount() {{ return "${{STUB_ALPINE_RC:-0}}"; }}
generate_sbom_python() {{ return 0; }}
generate_sbom_pwa()    {{ return 0; }}
# The fresh inventory differs from the committed one, so a test can tell
# which of the two reached the image.
generate_sbom_condensed() {{
    [ "${{STUB_CONDENSED_RC:-0}}" = 0 ] || return 1
    cat > "$SBOM_OUTPUT_DIR/sbom-condensed-$1.json" <<'EOF'
{_inventory("pkg:apk/alpine/openssl@3.5.1-r0")}
EOF
}}
source '{RPI_LIB.as_posix()}'
MOUNT_DIR='{rootfs.as_posix()}'
BUILD_DIR='{build.as_posix()}'
OUTPUT_DIR='{out.as_posix()}'
SBOM_OUTPUT_DIR='{artifacts.as_posix()}'
UPDATE_SBOM_PATH=/etc/gadnet/sbom/components.json
CHROOT_MOUNTED=false
PIP_CACHE_MOUNTED=false
"""
    full_env = dict(os.environ)
    full_env["PATH"] = f"{bindir.as_posix()}{os.pathsep}{full_env.get('PATH', '')}"
    full_env.update(env)
    return subprocess.run(
        ["bash", "-c", prelude + script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=full_env,
    )


def _committed(tmp_path: Path) -> Path:
    art = tmp_path / "artifacts"
    art.mkdir(exist_ok=True)
    path = art / f"sbom-condensed-{VERSION}.json"
    path.write_text(_inventory("pkg:apk/alpine/openssl@3.5.0-r0"), encoding="utf-8")
    return path


def _shipped(tmp_path: Path) -> dict:
    return json.loads(
        (tmp_path / "rootfs/etc/gadnet/sbom/components.json").read_text(
            encoding="utf-8"
        )
    )


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq required")
def test_image_gets_the_inventory_generated_by_this_build(tmp_path: Path) -> None:
    _committed(tmp_path)
    result = _run(tmp_path, "stage_component_inventory; echo rc=$?")
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    purls = [c["purl"] for c in _shipped(tmp_path)["components"]]
    assert purls == ["pkg:apk/alpine/openssl@3.5.1-r0"]
    assert (tmp_path / "out/components.shipped.json").is_file()
    assert "COMMITTED" not in result.stdout


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq required")
@pytest.mark.parametrize("invalid", ["", "[]", '{"components": []}'])
def test_invalid_inventory_never_truncates_installed_copy(tmp_path: Path, invalid: str):
    source = tmp_path / "invalid.json"
    source.write_text(invalid)
    installed = tmp_path / "rootfs/etc/gadnet/sbom/components.json"
    installed.parent.mkdir(parents=True)
    previous = _inventory("pkg:apk/alpine/unbound@1.24.0-r0")
    installed.write_text(previous)
    result = _run(tmp_path, f"install_component_inventory '{source}' || echo refused")
    assert "refused" in result.stdout
    assert installed.read_text() == previous


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq required")
def test_release_build_refuses_a_stale_inventory(tmp_path: Path) -> None:
    _committed(tmp_path)
    result = _run(
        tmp_path,
        "stage_component_inventory || echo refused",
        GADNET_RELEASE_BUILD="1",
        STUB_CONDENSED_RC="1",
    )
    assert "refused" in result.stdout, result.stdout + result.stderr
    assert not (tmp_path / "rootfs/etc/gadnet/sbom/components.json").exists()


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq required")
def test_release_build_refuses_when_a_surface_sbom_fails(tmp_path: Path) -> None:
    _committed(tmp_path)
    result = _run(
        tmp_path,
        "stage_component_inventory || echo refused",
        GADNET_RELEASE_BUILD="1",
        STUB_ALPINE_RC="1",
    )
    assert "refused" in result.stdout, result.stdout + result.stderr


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq required")
def test_dev_build_falls_back_to_the_committed_inventory_and_says_so(
    tmp_path: Path,
) -> None:
    _committed(tmp_path)
    result = _run(
        tmp_path, "stage_component_inventory; echo rc=$?", STUB_CONDENSED_RC="1"
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert "describes the previous build" in result.stdout
    purls = [c["purl"] for c in _shipped(tmp_path)["components"]]
    assert purls == ["pkg:apk/alpine/openssl@3.5.0-r0"]


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq required")
def test_verify_accepts_the_same_components_with_a_new_timestamp(
    tmp_path: Path,
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "components.shipped.json").write_text(
        _inventory("pkg:a", "pkg:b", generated="2026-09-24T01:00:00Z"), encoding="utf-8"
    )
    art = tmp_path / "artifacts"
    art.mkdir()
    (art / f"sbom-condensed-{VERSION}.json").write_text(
        _inventory("pkg:a", "pkg:b", generated="2026-09-24T01:05:00Z"), encoding="utf-8"
    )
    result = _run(
        tmp_path,
        "verify_shipped_component_inventory; echo rc=$?",
        GADNET_RELEASE_BUILD="1",
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert "matches the committed artifact" in result.stdout


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq required")
def test_verify_fails_a_release_whose_image_inventory_differs(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "components.shipped.json").write_text(_inventory("pkg:a"), encoding="utf-8")
    art = tmp_path / "artifacts"
    art.mkdir()
    (art / f"sbom-condensed-{VERSION}.json").write_text(
        _inventory("pkg:a", "pkg:b"), encoding="utf-8"
    )
    release = _run(
        tmp_path,
        "verify_shipped_component_inventory || echo mismatch",
        GADNET_RELEASE_BUILD="1",
    )
    assert "mismatch" in release.stdout, release.stdout + release.stderr
    dev = _run(tmp_path, "verify_shipped_component_inventory; echo rc=$?")
    assert "rc=0" in dev.stdout and "WARN" in dev.stdout, dev.stdout


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq required")
def test_shipped_copy_survives_the_wsl_build_dir_cleanup(tmp_path: Path) -> None:
    _committed(tmp_path)
    result = _run(
        tmp_path,
        'stage_component_inventory && rm -rf "$BUILD_DIR"'
        " && verify_shipped_component_inventory; echo rc=$?",
        GADNET_RELEASE_BUILD="1",
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert "matches the committed artifact" in result.stdout
    assert "No component inventory" not in result.stdout


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq required")
def test_a_previous_builds_copy_is_not_taken_for_this_one(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "components.shipped.json").write_text(
        _inventory("pkg:stale"), encoding="utf-8"
    )
    result = _run(
        tmp_path,
        "stage_component_inventory; echo rc=$?",
        STUB_CONDENSED_RC="1",
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert not (out / "components.shipped.json").exists()


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq required")
def test_image_gets_the_known_vulnerabilities_manifest(tmp_path: Path) -> None:
    _committed(tmp_path)
    result = _run(
        tmp_path, "stage_component_inventory; echo rc=$?", GADNET_RELEASE_BUILD="1"
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    manifest = json.loads(
        (tmp_path / "rootfs/etc/gadnet/sbom/known-vulnerabilities.json").read_text(
            encoding="utf-8"
        )
    )
    assert manifest["version"] == VERSION
    assert manifest["items"] == []


def _main_body() -> str:
    text = BUILD.read_text(encoding="utf-8")
    start = text.index("main() {")
    return text[start : text.index("\n}\n", start)]


def _calls(body: str) -> list[str]:
    return re.findall(r"^\s*([a-z_]+)\b", body, flags=re.MULTILINE)


def test_build_stages_the_inventory_while_the_rootfs_is_still_writable() -> None:
    calls = _calls(_main_body())
    assert calls.index("run_post_install_security_scan") < calls.index(
        "stage_component_inventory"
    )
    assert calls.index("stage_component_inventory") < calls.index(
        "cleanup_and_finalize"
    )
    assert calls.index("generate_sbom_all") < calls.index(
        "verify_shipped_component_inventory"
    )


def test_phase_7_no_longer_copies_the_committed_inventory() -> None:
    text = RPI_LIB.read_text(encoding="utf-8")
    start = text.index("configure_rpi_boot() {")
    body = text[start : text.index("\n}\n", start)]
    assert "install_component_inventory" not in body
    assert "sbom-condensed" not in re.sub(r"^\s*#.*$", "", body, flags=re.MULTILINE)
