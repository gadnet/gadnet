from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
INSTALLER = ROOT / "image/build-lib/openssl-security.sh"


@pytest.mark.parametrize("altered", ["key", "artifact", "recipe"])
def test_reject_untrusted_build_before_installation(tmp_path, altered):
    assert INSTALLER.is_file()
    project = tmp_path / "project"
    config = project / "image/config"
    keys = config / "security-patches"
    keys.mkdir(parents=True)
    public_key = keys / "gadnet-openssl-security.rsa.pub"
    public_key.write_bytes(b"test public key")
    key_digest = hashlib.sha256(public_key.read_bytes()).hexdigest()
    if altered == "key":
        public_key.write_bytes(b"altered public key")
    (config / "openssl-security.conf").write_text(
        "OPENSSL_SECURITY_VERSION=3.5.9-r1\n"
        f"OPENSSL_SECURITY_KEY_SHA256={key_digest}\n"
    )
    recipe = project / "image/build-lib/openssl-security"
    recipe.mkdir(parents=True)
    recipe_file = recipe / "APKBUILD"
    recipe_file.write_text("reviewed recipe\n")
    file_digest = hashlib.sha256(recipe_file.read_bytes()).hexdigest()
    recipe_digest = hashlib.sha256(f"{file_digest}  ./APKBUILD\n".encode()).hexdigest()
    if altered == "recipe":
        recipe_digest = "0" * 64
    cache = tmp_path / "cache"
    packages = cache / "openssl-security/3.5.9-r1/aarch64"
    packages.mkdir(parents=True)
    artifact = packages / "openssl-3.5.9-r1.apk"
    artifact.write_bytes(b"original archive")
    (packages / "RECIPE_SHA256").write_text(recipe_digest + "\n")
    (packages / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in (artifact, packages / "RECIPE_SHA256")
        )
    )
    if altered == "artifact":
        artifact.write_bytes(b"altered archive")
    image = tmp_path / "image"
    (image / "tmp").mkdir(parents=True)
    called = tmp_path / "chroot-called"
    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; chroot() { touch "$CHROOT_CALLED"; return 99; }; '
            "install_openssl_security_packages",
            "bash",
            str(INSTALLER),
        ],
        env={
            **os.environ,
            "PROJECT_ROOT": str(project),
            "CACHE_DIR": str(cache),
            "MOUNT_DIR": str(image),
            "CHROOT_CALLED": str(called),
        },
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0, result.stdout + result.stderr
    if altered in {"key", "artifact"}:
        assert "FAILED" in result.stdout
    else:
        assert result.stderr == ""
    assert not called.exists()
    assert not list((image / "tmp").iterdir())
