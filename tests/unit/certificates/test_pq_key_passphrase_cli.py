from __future__ import annotations

import os
import shutil
import ssl
import subprocess
import sys
from pathlib import Path

import pytest

from api.certificates import openssl_cli
from api.certificates.openssl_cli import (
    PQ_KEY_PASSPHRASE_CURRENT,
    PQ_KEY_PASSPHRASE_MIGRATED,
    PQ_KEY_PASSPHRASE_UNREADABLE,
    cli_passphrase,
    legacy_cli_effective_passphrase,
    migrate_pq_key_passphrase,
)

DEVICE_LIKE = b"AB\ncdefghijklmnop\x00qrstuvwxyz012345"

_OPENSSL = shutil.which("openssl")

requires_openssl = pytest.mark.skipif(_OPENSSL is None, reason="openssl not on PATH")
requires_pq_cli = pytest.mark.skipif(
    sys.platform == "win32" or not openssl_cli.is_openssl_cli_pqc_available(),
    reason="needs pass_fds and an openssl CLI with ML-DSA-65 (OpenSSL >= 3.5)",
)


@pytest.fixture(autouse=True)
def _forget_known_current_keys():
    openssl_cli._PQ_KEYS_KNOWN_CURRENT.clear()
    yield
    openssl_cli._PQ_KEYS_KNOWN_CURRENT.clear()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (b"plain-no-separators", b"plain-no-separators"),
        (b"AB\ncd", b"AB"),
        (b"AB\x00cd\nef", b"AB"),
        (b"\nAB", b""),
        (b"\x00AB", b""),
    ],
)
def test_legacy_form_is_the_prefix_before_newline_or_nul(raw, expected):
    assert legacy_cli_effective_passphrase(raw) == expected


def test_current_form_has_no_byte_the_cli_would_cut_at():
    encoded = cli_passphrase(bytes(range(256)))
    assert b"\n" not in encoded and b"\x00" not in encoded
    assert encoded == bytes(range(256)).hex().encode()


@requires_openssl
def test_real_openssl_cuts_a_password_source_at_the_newline(tmp_path: Path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    pass_file = tmp_path / "pass.bin"
    pass_file.write_bytes(DEVICE_LIKE)
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            _OPENSSL,
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-aes-256-cbc",
            "-pass",
            f"file:{pass_file}",
            "-out",
            str(key),
        ],
        check=True,
        capture_output=True,
    )
    pem = key.read_bytes()
    assert b"ENCRYPTED PRIVATE KEY" in pem

    load_pem_private_key(pem, password=legacy_cli_effective_passphrase(DEVICE_LIKE))
    with pytest.raises(ValueError):
        load_pem_private_key(pem, password=DEVICE_LIKE)


def _legacy_leaf(tmp_path: Path, raw: bytes) -> tuple[Path, Path]:
    key = tmp_path / "leaf.key"
    cert = tmp_path / "leaf.crt"
    openssl_cli._run_openssl(
        [
            "genpkey",
            "-algorithm",
            "ML-DSA-65",
            "-aes-256-cbc",
            "-pass",
            "fd:{PASS_FD}",
            "-out",
            str(key),
        ],
        raw_pass_pipe=raw,
    )
    openssl_cli._run_openssl(
        [
            "req",
            "-new",
            "-x509",
            "-key",
            str(key),
            "-passin",
            "fd:{PASS_FD}",
            "-subj",
            "/CN=admin-pq.gadnet",
            "-days",
            "2",
            "-out",
            str(cert),
        ],
        raw_pass_pipe=raw,
    )
    return cert, key


@requires_pq_cli
def test_device_failure_reproduces_and_the_listener_now_loads(tmp_path: Path):
    from api.certificates import ssl_manager

    cert, key = _legacy_leaf(tmp_path, DEVICE_LIKE)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with pytest.raises(ssl.SSLError, match="PEM lib"):
        ctx.load_cert_chain(str(cert), str(key), password=DEVICE_LIKE)

    built = ssl_manager.build_pq_ssl_context(str(cert), str(key), DEVICE_LIKE)
    assert built is not None
    assert ssl_manager.get_pq_ssl_build_error() is None
    assert migrate_pq_key_passphrase(key, DEVICE_LIKE) == PQ_KEY_PASSPHRASE_CURRENT
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key), password=cli_passphrase(DEVICE_LIKE))


@requires_pq_cli
def test_migration_is_one_time_and_keeps_the_key(tmp_path: Path):
    cert, key = _legacy_leaf(tmp_path, DEVICE_LIKE)
    before_pub = openssl_cli._run_openssl(
        ["pkey", "-in", str(key), "-passin", "fd:{PASS_FD}", "-pubout"],
        raw_pass_pipe=legacy_cli_effective_passphrase(DEVICE_LIKE) + b"\n",
    ).stdout
    before_pem = key.read_bytes()

    assert migrate_pq_key_passphrase(key, DEVICE_LIKE) == PQ_KEY_PASSPHRASE_MIGRATED
    assert key.read_bytes() != before_pem
    openssl_cli._PQ_KEYS_KNOWN_CURRENT.clear()
    assert migrate_pq_key_passphrase(key, DEVICE_LIKE) == PQ_KEY_PASSPHRASE_CURRENT

    after_pub = openssl_cli._run_openssl(
        ["pkey", "-in", str(key), "-passin", "fd:{PASS_FD}", "-pubout"],
        passphrase=DEVICE_LIKE,
    ).stdout
    assert after_pub == before_pub
    with pytest.raises(openssl_cli.OpenSSLCliError):
        openssl_cli._spawn_openssl(
            ["pkey", "-in", str(key), "-passin", "fd:{PASS_FD}", "-noout"],
            pass_pipe=b"AB\n",
            stdin_bytes=None,
            timeout=30,
        )


@requires_pq_cli
def test_empty_legacy_passphrase_is_migrated_too(tmp_path: Path):
    raw = b"\n" + os.urandom(31)
    cert, key = _legacy_leaf(tmp_path, raw)
    assert migrate_pq_key_passphrase(key, raw) == PQ_KEY_PASSPHRASE_MIGRATED
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key), password=cli_passphrase(raw))


@requires_pq_cli
def test_read_only_cli_use_falls_back_to_the_legacy_form(tmp_path: Path):
    cert, key = _legacy_leaf(tmp_path, DEVICE_LIKE)
    out = openssl_cli._run_openssl(
        ["pkey", "-in", str(key), "-passin", "fd:{PASS_FD}", "-pubout"],
        passphrase=DEVICE_LIKE,
    ).stdout
    assert b"BEGIN PUBLIC KEY" in out


@requires_pq_cli
@pytest.mark.asyncio
async def test_new_keys_load_in_python_with_the_raw_keypass(tmp_path: Path):
    from api.certificates import ssl_manager

    key = tmp_path / "leaf.key"
    cert = tmp_path / "leaf.crt"
    await openssl_cli.genpkey_mldsa65(key, DEVICE_LIKE)
    await openssl_cli._run_openssl_async(
        [
            "req",
            "-new",
            "-x509",
            "-key",
            str(key),
            "-passin",
            "fd:{PASS_FD}",
            "-subj",
            "/CN=admin-pq.gadnet",
            "-days",
            "2",
            "-out",
            str(cert),
        ],
        passphrase=DEVICE_LIKE,
    )
    assert ssl_manager.probe_pq_ssl_context(str(cert), str(key), DEVICE_LIKE) is None
    assert migrate_pq_key_passphrase(key, DEVICE_LIKE) == PQ_KEY_PASSPHRASE_CURRENT


@requires_pq_cli
def test_probe_names_the_failure_and_unreadable_is_reported(tmp_path: Path):
    from api.certificates import ssl_manager

    cert, key = _legacy_leaf(tmp_path, b"something-else-entirely")
    reason = ssl_manager.probe_pq_ssl_context(str(cert), str(key), DEVICE_LIKE)
    assert reason is not None and "could not be loaded" in reason
    assert migrate_pq_key_passphrase(key, DEVICE_LIKE) == PQ_KEY_PASSPHRASE_UNREADABLE


def test_probe_reports_a_missing_leaf(tmp_path: Path):
    from api.certificates import ssl_manager

    reason = ssl_manager.probe_pq_ssl_context(
        str(tmp_path / "none.crt"), str(tmp_path / "none.key"), DEVICE_LIKE
    )
    assert reason is not None and "not found" in reason
