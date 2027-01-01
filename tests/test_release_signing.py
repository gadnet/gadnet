from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
IMAGE_FINALIZE = REPO_ROOT / "image" / "build-lib" / "image-finalize.sh"


def test_image_finalize_has_slhdsa_signing_block():
    text = IMAGE_FINALIZE.read_text(encoding="utf-8")
    assert "GADNET_SLHDSA_SIGN_KEY" in text
    assert "SLH-DSA-SHA2-128s" in text
    assert "img.gz.sha256.slhdsa.sig" in text


def test_image_finalize_keeps_gpg_path():
    text = IMAGE_FINALIZE.read_text(encoding="utf-8")
    assert "GADNET_GPG_SIGN_KEY" in text
    assert "img.gz.asc" in text


def test_slhdsa_sidecar_copied_to_output_dir():
    text = IMAGE_FINALIZE.read_text(encoding="utf-8")
    assert "${IMAGE_NAME}.img.gz.sha256.slhdsa.sig" in text
    assert (
        text.count("img.gz.sha256.slhdsa.sig") >= 2
    ), "T0-4 expected sidecar both produced and copied to output dir"


def test_image_signature_requires_the_signer_matching_the_anchor(tmp_path):
    bash = shutil.which("bash")
    openssl = shutil.which("openssl")
    if not bash or not openssl:
        pytest.skip("bash and OpenSSL are required")
    capability = subprocess.run(
        [openssl, "list", "-signature-algorithms"], capture_output=True, check=True
    )
    if b"SLH-DSA-SHA2-128s" not in capability.stdout:
        pytest.skip("OpenSSL lacks SLH-DSA support")
    image = tmp_path / "router.img.gz"
    with image.open("wb") as handle:
        handle.truncate(2**31 + 1)
    checksum = subprocess.run(
        ["sha256sum", image.name], cwd=tmp_path, capture_output=True, check=True
    )
    sums = Path(str(image) + ".sha256")
    sums.write_bytes(checksum.stdout)
    anchor = tmp_path / "anchor.pem"
    key = tmp_path / "signer.pem"
    different = tmp_path / "different.pem"
    for private_key in (key, different):
        subprocess.run(
            [
                openssl,
                "genpkey",
                "-algorithm",
                "SLH-DSA-SHA2-128s",
                "-out",
                str(private_key),
            ],
            check=True,
        )
    subprocess.run(
        [openssl, "pkey", "-in", str(key), "-pubout", "-out", str(anchor)], check=True
    )

    def sign(signing_key):
        return subprocess.run(
            [
                bash,
                "-c",
                'source "$1"; _sign_release_image_slhdsa "$2" "$3" "$4"',
                "bash",
                str(IMAGE_FINALIZE),
                str(image),
                str(signing_key),
                str(anchor),
            ],
            capture_output=True,
            check=False,
        )

    sidecar = Path(str(sums) + ".slhdsa.sig")
    assert sign(different).returncode != 0
    assert not sidecar.exists()
    assert sign(key).returncode == 0
    assert sidecar.stat().st_size == 7856
    sidecar.unlink()
    with image.open("r+b") as handle:
        handle.write(b"x")
    assert sign(key).returncode != 0
    assert not sidecar.exists()
