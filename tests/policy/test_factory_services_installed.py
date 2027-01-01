import subprocess
from pathlib import Path

import pytest
from test_sbom_cve_report_in_build import BASH

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")


def test_factory_services_installed_without_enabling(tmp_path: Path) -> None:
    target = tmp_path / "root"
    (target / "etc/init.d").mkdir(parents=True)
    script = f"""set -eu
source "{ROOT.as_posix()}/image/build-lib/gadnet-install.sh"
PROJECT_ROOT="{ROOT.as_posix()}"
MOUNT_DIR="{target.as_posix()}"
info() {{ :; }}
error() {{ echo "$*" >&2; }}
chroot() {{ echo "services must not be enabled yet" >&2; exit 99; }}
install_factory_service_files
"""
    result = subprocess.run(
        [str(BASH), "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    templates = ROOT / "router/system/init.d"
    expected = {
        p.name for p in templates.iterdir() if p.is_file() and p.name != "README.md"
    }
    assert {p.name for p in (target / "etc/init.d").iterdir()} == expected
    assert "first-boot-stage2" in expected
    for name in expected:
        installed = target / "etc/init.d" / name
        assert installed.read_bytes() == (templates / name).read_bytes().replace(
            b"\r\n", b"\n"
        )
        assert installed.stat().st_mode & 0o777 == 0o755
    assert not (target / "etc/runlevels").exists()
