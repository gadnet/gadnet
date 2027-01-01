import os
import subprocess
from pathlib import Path

import pytest

LIB = Path(__file__).resolve().parents[3] / "scripts/lib/system-ca-distrust.sh"
pytestmark = pytest.mark.skipif(os.name == "nt", reason="requires POSIX shell")


def run(root):
    return subprocess.run(
        [
            "sh",
            "-c",
            '. "$1"; distrust_emsign_config "$2"',
            "test",
            str(LIB),
            str(root),
        ],
        capture_output=True,
        timeout=10,
    )


def test_revoked_root_disabled_and_operator_choices_preserved(tmp_path):
    certs = tmp_path / "usr/share/ca-certificates/mozilla"
    certs.mkdir(parents=True)
    (certs / "emSign_Root_CA_-_G1.crt").write_text("public certificate fixture")
    (tmp_path / "etc").mkdir()
    config = tmp_path / "etc/ca-certificates.conf"
    config.write_text(
        "# operator\n!mozilla/Other_Root.crt\nmozilla/emSign_Root_CA_-_G1.crt\n"
    )
    assert run(tmp_path).returncode == 0
    first = config.read_text()
    assert "!mozilla/emSign_Root_CA_-_G1.crt\n" in first
    assert "!mozilla/Other_Root.crt\n" in first
    assert first.startswith("# operator\n")
    assert run(tmp_path).returncode == 0
    assert config.read_text() == first


def test_missing_config_is_created(tmp_path):
    assert run(tmp_path).returncode == 0
    assert (tmp_path / "etc/ca-certificates.conf").is_file()


def test_symlink_config_is_rejected_without_changing_target(tmp_path):
    (tmp_path / "etc").mkdir()
    target = tmp_path / "keep"
    target.write_text("preserve")
    (tmp_path / "etc/ca-certificates.conf").symlink_to(target)
    assert run(tmp_path).returncode != 0
    assert target.read_text() == "preserve"
