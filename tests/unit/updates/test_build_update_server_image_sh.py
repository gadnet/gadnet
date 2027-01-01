from __future__ import annotations

import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

SCRIPT = Path("release/server/build-update-server-image.sh").resolve()

pytestmark = pytest.mark.skipif(
    shutil.which("sh") is None or shutil.which("openssl") is None,
    reason="POSIX sh and openssl are needed to run the script",
)

FLEET = "gadnet-fleet-1"
DOMAIN = "updates.example.com"
PUBKEY = b"-----BEGIN PUBLIC KEY-----\nMBIwDQYLKwYBBAECgQABAgAALQ==\n-----END PUBLIC KEY-----\n"


def _pem_pair() -> tuple[bytes, bytes]:
    key = ed25519.Ed25519PrivateKey.generate()
    return (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
    )


def _router(root: Path, *, fleet_pem: bytes | None = None) -> None:
    (root / "config" / "fleet").mkdir(parents=True)
    (root / "config" / "fleet-keys").mkdir()
    (root / "config" / "system.conf").write_text(
        'export UPDATE_ENABLED="true"\n'
        f'export UPDATE_MANIFEST_URL="https://{DOMAIN}/v1/manifest.json"\n'
        f'export UPDATE_FLEET_ID="{FLEET}"\n',
        encoding="utf-8",
    )
    (root / "config" / "release-public-key-slhdsa.pem").write_bytes(PUBKEY)
    private, public = _pem_pair()
    (root / "config" / "fleet" / f"{FLEET}.key").write_bytes(private)
    (root / "config" / "fleet-keys" / f"{FLEET}.pem").write_bytes(
        fleet_pem if fleet_pem is not None else public
    )


def _server(root: Path) -> Path:
    deploy = root / "deploy"
    deploy.mkdir(parents=True)
    (deploy / "install.sh").write_text(
        "#!/usr/bin/env bash\n"
        'if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then echo usage; exit 0; fi\n'
        "exit 3\n"
    )
    (deploy / "harden-host.sh").write_text(
        "#!/usr/bin/env bash\n"
        'if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then echo usage; exit 0; fi\n'
        "exit 3\n"
    )
    for name in (
        "host-lib.sh",
        "Dockerfile",
        "compose.yml",
        "lock-requirements.sh",
        "gadnet-update-server.service.template",
        "nginx-vhost.conf.template",
        "nginx-bootstrap.conf.template",
    ):
        (deploy / name).write_text(f"# {name}\n")
    (root / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "1.2.3"\n')
    (root / "src" / "gadnet_update_server").mkdir(parents=True)
    (root / "src" / "gadnet_update_server" / "__init__.py").write_text(
        '__version__ = "1.2.3"\n'
    )
    (root / "config").mkdir()
    return root


def _build(
    router: Path, server: Path, out: Path, *extra: str
) -> subprocess.CompletedProcess:
    env = dict(os.environ, PREPARE_REPO_ROOT=str(router))
    return subprocess.run(
        [
            "sh",
            str(SCRIPT),
            "--server-dir",
            str(server),
            "--output",
            str(out),
            "--skip-image",
            *extra,
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def _extract(out: Path) -> Path:
    archives = list(out.glob("*.tar.gz"))
    assert len(archives) == 1, archives
    with tarfile.open(archives[0]) as tar:
        if hasattr(tarfile, "data_filter"):
            tar.extractall(out / "x", filter="data")
        else:
            tar.extractall(out / "x")
    (bundle,) = (out / "x").iterdir()
    return bundle


def test_archive_carries_everything_a_clean_host_needs(tmp_path: Path) -> None:
    router, server, out = tmp_path / "r", _server(tmp_path / "s"), tmp_path / "out"
    _router(router)
    result = _build(router, server, out)
    assert result.returncode == 0, result.stdout + result.stderr
    bundle = _extract(out)
    assert bundle.name == f"gadnet-update-server-{DOMAIN}-1.2.3"
    for relative in (
        "deploy/install.sh",
        "deploy/harden-host.sh",
        "deploy/host-lib.sh",
        "deploy/nginx-vhost.conf.template",
        "deploy/gadnet-update-server.service.template",
        "deploy/nginx-bootstrap.conf.template",
        "deploy/Dockerfile",
        "config/release-public-key-slhdsa.pem",
        f"config/fleet-keys/{FLEET}.pem",
        "config/server.conf",
        "install-update-server.sh",
        "README-DEPLOY.txt",
        "SHA256SUMS",
    ):
        assert (bundle / relative).is_file(), relative
    assert (bundle / "config" / "fleet-keys" / f"{FLEET}.pem").read_bytes() == (
        router / "config" / "fleet-keys" / f"{FLEET}.pem"
    ).read_bytes()


def test_wrapper_names_the_domain_fleet_and_image(tmp_path: Path) -> None:
    router, server, out = tmp_path / "r", _server(tmp_path / "s"), tmp_path / "out"
    _router(router)
    assert _build(router, server, out).returncode == 0
    wrapper = (_extract(out) / "install-update-server.sh").read_text()
    assert f'--domain "{DOMAIN}"' in wrapper
    assert f"config/fleet-keys/{FLEET}.pem" in wrapper
    assert '--image "gadnet-update-server:1.2.3"' in wrapper
    assert "docker load" in wrapper


def test_domain_comes_from_the_manifest_url_the_routers_poll(tmp_path: Path) -> None:
    router, server, out = tmp_path / "r", _server(tmp_path / "s"), tmp_path / "out"
    _router(router)
    result = _build(router, server, out)
    assert result.returncode == 0
    assert f"domain {DOMAIN} (from UPDATE_MANIFEST_URL)" in result.stdout
    conf = (_extract(out) / "config" / "server.conf").read_text()
    assert f"DOMAIN={DOMAIN}" in conf
    assert "REQUIRE_DEVICE_IDENTITY=true" in conf
    assert "KEX_REQUIRED=false" in conf


def test_no_private_key_travels_in_the_archive(tmp_path: Path) -> None:
    router, server, out = tmp_path / "r", _server(tmp_path / "s"), tmp_path / "out"
    _router(router)
    assert _build(router, server, out).returncode == 0
    assert (server / "config" / "server-identity-ed25519.pem").is_file()
    bundle = _extract(out)
    names = [p.name for p in bundle.rglob("*") if p.is_file()]
    assert "server-identity-ed25519.pem" not in names
    assert not any(n.endswith(".key") for n in names)
    assert not any("priv" in n for n in names)


def test_sha256sums_cover_every_file_and_verify(tmp_path: Path) -> None:
    router, server, out = tmp_path / "r", _server(tmp_path / "s"), tmp_path / "out"
    _router(router)
    assert _build(router, server, out).returncode == 0
    bundle = _extract(out)
    listed = {
        line.split(maxsplit=1)[1].lstrip("*")
        for line in (bundle / "SHA256SUMS").read_text().splitlines()
    }
    on_disk = {
        p.relative_to(bundle).as_posix()
        for p in bundle.rglob("*")
        if p.is_file() and p.name != "SHA256SUMS"
    }
    assert listed == on_disk
    check = subprocess.run(
        ["sh", "-c", "sha256sum -c SHA256SUMS"],
        cwd=bundle,
        capture_output=True,
        text=True,
        check=False,
    )
    assert check.returncode == 0, check.stdout + check.stderr


def test_a_fleet_key_that_does_not_match_the_router_is_refused(tmp_path: Path) -> None:
    router, server, out = tmp_path / "r", _server(tmp_path / "s"), tmp_path / "out"
    _, stranger = _pem_pair()
    _router(router, fleet_pem=stranger)
    result = _build(router, server, out)
    assert result.returncode == 1
    assert "does not belong to" in result.stderr
    assert not list(out.glob("*.tar.gz"))


def test_check_only_builds_nothing(tmp_path: Path) -> None:
    router, server, out = tmp_path / "r", _server(tmp_path / "s"), tmp_path / "out"
    _router(router)
    (server / "config" / "fleet-keys").mkdir()
    shutil.copy(router / "config" / "release-public-key-slhdsa.pem", server / "config")
    shutil.copy(
        router / "config" / "fleet-keys" / f"{FLEET}.pem",
        server / "config" / "fleet-keys",
    )
    result = _build(router, server, out, "--check-only")
    assert result.returncode == 0, result.stdout + result.stderr
    assert not out.exists()


def test_a_script_whose_sourced_library_is_absent_is_named(tmp_path: Path) -> None:
    router, server, out = tmp_path / "r", _server(tmp_path / "s"), tmp_path / "out"
    _router(router)
    (server / "deploy" / "deploy-lib.sh").write_text("# deploy-lib.sh\n")
    (server / "deploy" / "install.sh").write_text(
        "#!/usr/bin/env bash\n"
        '. "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/deploy-lib.sh"\n'
        'if [[ "${1:-}" == --help ]]; then echo usage; exit 0; fi\n'
        "exit 3\n"
    )
    result = _build(router, server, out)
    assert result.returncode == 1
    assert (
        "deploy/install.sh sources deploy/deploy-lib.sh but the archive has no copy"
        in result.stderr
    )
    assert not list(out.glob("*.tar.gz"))
