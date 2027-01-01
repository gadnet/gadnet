from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from api.admin.ssh import keys

REPO = Path(__file__).resolve().parents[4]
HARNESS = REPO / "tests" / "js" / "openssh_key_harness.cjs"
MODULE = REPO / "router/api" / "static" / "js" / "core" / "openssh-key.js"


@pytest.fixture(scope="module")
def made() -> dict[str, Any]:
    if shutil.which("node") is None:
        pytest.skip("node required to run openssh-key.js")
    result = subprocess.run(  # noqa: S603
        ["node", str(HARNESS), str(MODULE)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _check_pair(pair: dict[str, Any], kind: type) -> None:
    private = serialization.load_ssh_private_key(
        pair["privateKey"].encode(), password=None
    )
    assert isinstance(private, kind)
    derived = private.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    assert pair["publicLine"].startswith(derived.decode() + " ")
    parsed = keys.parse_public_key(pair["publicLine"])
    assert parsed.fingerprint == pair["fingerprint"]


def test_ed25519_pair_round_trips(made: dict[str, Any]) -> None:
    assert made["ed"]["algorithm"] == "ssh-ed25519"
    _check_pair(made["ed"], ed25519.Ed25519PrivateKey)
    assert made["ed"]["publicLine"].endswith(" desk laptop")


def test_ecdsa_fallback_round_trips(made: dict[str, Any]) -> None:
    assert made["ec"]["algorithm"] == "ecdsa-sha2-nistp256"
    _check_pair(made["ec"], ec.EllipticCurvePrivateKey)


def test_launchers_pin_the_host_and_ignore_the_users_ssh_setup(
    made: dict[str, Any],
) -> None:
    for launcher, ext in ((made["windows"], ".cmd"), (made["posix"], ".sh")):
        text = launcher["content"]
        assert launcher["filename"].endswith(ext)
        for option in (
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "StrictHostKeyChecking=yes",
            "HostKeyAlias=gadnet-router",
            "HostKeyAlgorithms=ssh-ed25519",
            "PasswordAuthentication=no",
            "ForwardAgent=no",
        ):
            assert option in text, (ext, option)
        assert "admin@gadnet.lan" in text
        assert "gadnet:x:1" not in text
        assert "only from 192.168.1.3" in text
    posix = made["posix"]["content"]
    assert "umask 077" in posix and "trap 'rm -rf \"$D\"'" in posix
    win = made["windows"]["content"]
    assert "\r\n" in win and "icacls" in win and 'rmdir /s /q "%D%"' in win


def test_unexpected_values_never_reach_the_file(made: dict[str, Any]) -> None:
    assert "host name" in made["refused"]
