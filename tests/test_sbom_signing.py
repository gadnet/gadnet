from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SBOM_GENERATOR = REPO_ROOT / "image" / "build-lib" / "sbom-generator.sh"


def _openssl_supports_slhdsa() -> bool:
    if shutil.which("openssl") is None:
        return False
    try:
        out = subprocess.run(
            ["openssl", "list", "-signature-algorithms"],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return False
    return "SLH-DSA" in (out.stdout + out.stderr).upper()


REQUIRES_SLHDSA = pytest.mark.skipif(
    not _openssl_supports_slhdsa(),
    reason="openssl missing SLH-DSA (requires OpenSSL 3.5+; skipped on local dev hosts)",
)


def test_sbom_generator_defines_slhdsa_helper():
    text = SBOM_GENERATOR.read_text(encoding="utf-8")
    assert "_sbom_slhdsa_sign()" in text
    assert "GADNET_SLHDSA_SIGN_KEY" in text


def test_finalize_invokes_slhdsa_helper():
    text = SBOM_GENERATOR.read_text(encoding="utf-8")
    assert '_sbom_slhdsa_sign "$sbom_file"' in text


@REQUIRES_SLHDSA
def test_slhdsa_sign_skips_when_env_unset(tmp_path: Path):
    sbom = tmp_path / "sbom-python-test.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k != "GADNET_SLHDSA_SIGN_KEY"}
    proc = subprocess.run(
        [
            "bash",
            "-c",
            f"info() {{ :; }}; warn() {{ :; }}; source '{SBOM_GENERATOR}' && _sbom_slhdsa_sign '{sbom}'",
        ],
        env=env,
        check=False,
        capture_output=True,
    )
    assert proc.returncode == 0
    assert not (tmp_path / "sbom-python-test.json.slhdsa.sig").exists()


@REQUIRES_SLHDSA
def test_slhdsa_sign_emits_sidecar_when_env_set(tmp_path: Path):
    sbom = tmp_path / "sbom-python-test.json"
    sbom.write_text('{"bomFormat":"CycloneDX","components":[]}', encoding="utf-8")

    priv = tmp_path / "slh.priv.pem"
    pub = tmp_path / "slh.pub.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
    )

    env = {**os.environ, "GADNET_SLHDSA_SIGN_KEY": str(priv)}
    proc = subprocess.run(
        [
            "bash",
            "-c",
            f"info() {{ :; }}; warn() {{ :; }}; source '{SBOM_GENERATOR}' && _sbom_slhdsa_sign '{sbom}'",
        ],
        env=env,
        check=False,
        capture_output=True,
    )
    assert proc.returncode == 0, proc.stderr.decode()

    sig = tmp_path / "sbom-python-test.json.slhdsa.sig"
    assert sig.exists(), "T0-5 expected .slhdsa.sig sidecar next to SBOM"

    verify = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            str(pub),
            "-rawin",
            "-in",
            str(sbom),
            "-sigfile",
            str(sig),
        ],
        check=False,
        capture_output=True,
    )
    assert verify.returncode == 0, verify.stderr.decode()
