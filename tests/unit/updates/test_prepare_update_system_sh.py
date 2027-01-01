from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

SCRIPT = Path(__file__).resolve().parents[3] / "release/server/prepare-update-system.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("sh") is None or shutil.which("openssl") is None,
    reason="POSIX sh and openssl are needed to run the script",
)

FLEET = "gadnet-fleet-1"


def _pem_pair() -> tuple[bytes, bytes]:
    key = ed25519.Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private, public


def _router(
    root: Path,
    *,
    url: str = "https://updates.example.com/v1/manifest.json",
    fleet_id: str = FLEET,
    enabled: str = "true",
    with_pubkey: bool = True,
    fleet_pem: bytes | None = None,
) -> tuple[bytes, bytes]:
    (root / "config").mkdir(parents=True)
    (root / "config" / "system.conf").write_text(
        f'export UPDATE_ENABLED="{enabled}"\n'
        f'export UPDATE_MANIFEST_URL="{url}"\n'
        f'export UPDATE_FLEET_ID="{fleet_id}"\n',
        encoding="utf-8",
    )
    if with_pubkey:
        (root / "config" / "release-public-key-slhdsa.pem").write_bytes(
            b"-----BEGIN PUBLIC KEY-----\nMBIwDQYLKwYBBAECgQABAgAALQ==\n-----END PUBLIC KEY-----\n"
        )
    private, public = _pem_pair()
    (root / "config" / "fleet").mkdir()
    (root / "config" / "fleet-keys").mkdir()
    (root / "config" / "fleet" / f"{fleet_id}.key").write_bytes(private)
    (root / "config" / "fleet-keys" / f"{fleet_id}.pem").write_bytes(
        fleet_pem if fleet_pem is not None else public
    )
    return private, public


def _server(
    root: Path,
    router: Path,
    *,
    domain: str = "updates.example.com",
    kex_required: str = "false",
) -> Path:
    (root / "deploy").mkdir(parents=True)
    (root / "deploy" / "Dockerfile").write_text("FROM scratch\n")
    (root / "config" / "fleet-keys").mkdir(parents=True)
    shutil.copy(
        router / "config" / "release-public-key-slhdsa.pem",
        root / "config" / "release-public-key-slhdsa.pem",
    )
    shutil.copy(
        router / "config" / "fleet-keys" / f"{FLEET}.pem",
        root / "config" / "fleet-keys" / f"{FLEET}.pem",
    )
    (root / "config" / "server.conf").write_text(
        f"DOMAIN={domain}\nREQUIRE_DEVICE_IDENTITY=true\nKEX_REQUIRED={kex_required}\n",
        encoding="utf-8",
    )
    return root


def _check(router: Path, server: Path | None) -> subprocess.CompletedProcess:
    env = dict(os.environ, PREPARE_REPO_ROOT=str(router))
    args = ["sh", str(SCRIPT), "--check"]
    if server is not None:
        args += ["--server-dir", str(server)]
    else:
        args += ["--server-dir", str(router / "no-such-server")]
    return subprocess.run(args, capture_output=True, text=True, env=env, check=False)


def test_consistent_inputs_pass(tmp_path: Path) -> None:
    router = tmp_path / "router"
    _router(router)
    server = _server(tmp_path / "server", router)
    result = _check(router, server)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "CHECK OK" in result.stdout
    assert "server holds the same fleet public key" in result.stdout


def test_missing_release_public_key_fails_when_updates_are_on(tmp_path: Path) -> None:
    router = tmp_path / "router"
    _router(router, with_pubkey=False)
    result = _check(router, None)
    assert result.returncode == 1
    assert "release-public-key-slhdsa.pem is missing" in result.stderr


def test_missing_release_public_key_is_tolerated_when_updates_are_off(
    tmp_path: Path,
) -> None:
    router = tmp_path / "router"
    _router(router, with_pubkey=False, enabled="false")
    result = _check(router, None)
    assert result.returncode == 0
    assert "tolerated" in result.stderr


def test_fleet_public_key_must_belong_to_the_private_key(tmp_path: Path) -> None:
    router = tmp_path / "router"
    _, stranger_public = _pem_pair()
    _router(router, fleet_pem=stranger_public)
    result = _check(router, None)
    assert result.returncode == 1
    assert "does not belong to" in result.stderr


def test_server_must_hold_the_same_fleet_key(tmp_path: Path) -> None:
    router = tmp_path / "router"
    _router(router)
    server = _server(tmp_path / "server", router)
    _, other = _pem_pair()
    (server / "config" / "fleet-keys" / f"{FLEET}.pem").write_bytes(other)
    result = _check(router, server)
    assert result.returncode == 1
    assert f"config/fleet-keys/{FLEET}.pem differs" in result.stderr


def test_server_without_the_fleet_key_fails(tmp_path: Path) -> None:
    router = tmp_path / "router"
    _router(router)
    server = _server(tmp_path / "server", router)
    (server / "config" / "fleet-keys" / f"{FLEET}.pem").unlink()
    result = _check(router, server)
    assert result.returncode == 1
    assert "every router would be redirected" in result.stderr


def test_manifest_url_must_name_the_servers_domain(tmp_path: Path) -> None:
    router = tmp_path / "router"
    _router(router, url="https://updates.other.example/v1/manifest.json")
    server = _server(tmp_path / "server", router, domain="updates.example.com")
    result = _check(router, server)
    assert result.returncode == 1
    assert "router polls updates.other.example" in result.stderr


def test_plain_http_manifest_url_is_refused(tmp_path: Path) -> None:
    router = tmp_path / "router"
    _router(router, url="http://updates.example.com/v1/manifest.json")
    result = _check(router, None)
    assert result.returncode == 1
    assert "must be https" in result.stderr


def test_kex_required_on_the_server_is_a_failure(tmp_path: Path) -> None:
    router = tmp_path / "router"
    _router(router)
    server = _server(tmp_path / "server", router, kex_required="true")
    result = _check(router, server)
    assert result.returncode == 1
    assert "KEX_REQUIRED=true" in result.stderr


def test_a_test_fleet_id_is_a_warning_not_a_failure(tmp_path: Path) -> None:
    router = tmp_path / "router"
    _router(router, fleet_id="gadnet-test-fleet-1")
    result = _check(router, None)
    assert result.returncode == 0
    assert "TEST fleet" in result.stderr


def test_enrollment_mode_requires_no_shared_fleet_keys(tmp_path: Path) -> None:
    router = tmp_path / "router"
    _router(router)
    with (router / "config/system.conf").open("a") as stream:
        stream.write('export UPDATE_ENROLLMENT_ENABLED="true"\n')
    shutil.rmtree(router / "config/fleet")
    shutil.rmtree(router / "config/fleet-keys")
    result = _check(router, None)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "no fleet key is required in the image" in result.stdout
