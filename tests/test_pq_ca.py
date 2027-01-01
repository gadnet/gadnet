from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest


def _openssl_pqc_available() -> bool:
    try:
        result = subprocess.run(
            ["openssl", "list", "-signature-algorithms"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return result.returncode == 0 and "ML-DSA-65" in result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


requires_openssl_pqc = pytest.mark.skipif(
    not _openssl_pqc_available(),
    reason="openssl CLI lacks ML-DSA-65 (need OpenSSL >=3.5 from @edge-main)",
)


@pytest.fixture
def pq_ca_dir(tmp_path: Path) -> Path:
    d = tmp_path / "pq"
    d.mkdir()
    return d


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)


@requires_openssl_pqc
def test_genpkey_mldsa65_produces_encrypted_pem(pq_ca_dir: Path) -> None:
    from api.certificates.openssl_cli import cli_passphrase, genpkey_mldsa65

    key_path = pq_ca_dir / "k.pem"
    passphrase = b"x" * 32
    asyncio.run(genpkey_mldsa65(key_path, passphrase))

    assert key_path.exists()
    text = key_path.read_text()
    assert "BEGIN ENCRYPTED PRIVATE KEY" in text or "BEGIN PRIVATE KEY" in text

    result = _run(
        ["openssl", "pkey", "-in", str(key_path), "-passin", "stdin", "-text", "-noout"]
    )
    result2 = subprocess.run(
        [
            "openssl",
            "pkey",
            "-in",
            str(key_path),
            "-passin",
            "pass:" + cli_passphrase(passphrase).decode("ascii"),
            "-text",
            "-noout",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result2.returncode == 0, result2.stderr
    assert "ML-DSA-65" in result2.stdout or "ML-DSA" in result2.stdout


@requires_openssl_pqc
def test_pq_root_self_sig_validates(pq_ca_dir: Path) -> None:
    from api.certificates.openssl_cli import genpkey_mldsa65, req_selfsign_root

    key_path = pq_ca_dir / "root.key"
    cert_path = pq_ca_dir / "root.crt"
    passphrase = b"p" * 32

    async def _do() -> None:
        await genpkey_mldsa65(key_path, passphrase)
        await req_selfsign_root(
            key_path,
            cert_path,
            subject="/C=PL/O=test/CN=test PQ Root",
            passphrase=passphrase,
            validity_days=30,
            ext_conf=(
                "[ req ]\n"
                "distinguished_name = req_distinguished_name\n"
                "prompt = no\n\n"
                "[ req_distinguished_name ]\n"
                "[ v3_ca ]\n"
                "basicConstraints = critical, CA:TRUE\n"
                "keyUsage = critical, keyCertSign, cRLSign\n"
            ),
        )

    asyncio.run(_do())
    assert cert_path.exists()

    verify = _run(["openssl", "verify", "-CAfile", str(cert_path), str(cert_path)])
    assert verify.returncode == 0, verify.stderr

    show = _run(["openssl", "x509", "-in", str(cert_path), "-noout", "-text"])
    assert "ML-DSA-65" in show.stdout


@requires_openssl_pqc
def test_pq_intermediate_chains_to_pq_root(pq_ca_dir: Path) -> None:
    from api.certificates.openssl_cli import (
        genpkey_mldsa65,
        req_selfsign_root,
        req_sign_intermediate,
    )

    root_key = pq_ca_dir / "root.key"
    root_crt = pq_ca_dir / "root.crt"
    int_key = pq_ca_dir / "int.key"
    int_crt = pq_ca_dir / "int.crt"
    passphrase = b"q" * 32

    root_ext = (
        "[ req ]\n"
        "distinguished_name = req_distinguished_name\n"
        "prompt = no\n\n"
        "[ req_distinguished_name ]\n"
        "[ v3_ca ]\n"
        "basicConstraints = critical, CA:TRUE, pathlen:1\n"
        "keyUsage = critical, keyCertSign, cRLSign\n"
    )
    int_ext = (
        root_ext + "[ v3_intermediate_ca ]\n"
        "basicConstraints = critical, CA:TRUE, pathlen:0\n"
        "keyUsage = critical, keyCertSign, cRLSign\n"
    )

    async def _do() -> None:
        await genpkey_mldsa65(root_key, passphrase)
        await req_selfsign_root(
            root_key,
            root_crt,
            subject="/C=PL/O=test/CN=test PQ Root",
            passphrase=passphrase,
            validity_days=30,
            ext_conf=root_ext,
        )
        await genpkey_mldsa65(int_key, passphrase)
        await req_sign_intermediate(
            int_key_path=int_key,
            int_csr_subject="/C=PL/O=test/CN=test PQ Intermediate",
            int_passphrase=passphrase,
            ca_cert=root_crt,
            ca_key=root_key,
            ca_passphrase=passphrase,
            out_cert=int_crt,
            validity_days=15,
            ext_conf=int_ext,
        )

    asyncio.run(_do())
    verify = _run(["openssl", "verify", "-CAfile", str(root_crt), str(int_crt)])
    assert verify.returncode == 0, verify.stderr


@requires_openssl_pqc
def test_pq_crl_signed_with_mldsa65(pq_ca_dir: Path) -> None:
    from api.certificates.openssl_cli import (
        gen_empty_crl,
        genpkey_mldsa65,
        req_selfsign_root,
        req_sign_intermediate,
    )

    root_key = pq_ca_dir / "root.key"
    root_crt = pq_ca_dir / "root.crt"
    int_key = pq_ca_dir / "int.key"
    int_crt = pq_ca_dir / "int.crt"
    crl_path = pq_ca_dir / "int.crl"
    passphrase = b"r" * 32

    root_ext = (
        "[ req ]\n"
        "distinguished_name = req_distinguished_name\n"
        "prompt = no\n\n"
        "[ req_distinguished_name ]\n"
        "[ v3_ca ]\n"
        "basicConstraints = critical, CA:TRUE, pathlen:1\n"
        "keyUsage = critical, keyCertSign, cRLSign\n"
    )
    int_ext = (
        root_ext + "[ v3_intermediate_ca ]\n"
        "basicConstraints = critical, CA:TRUE, pathlen:0\n"
        "keyUsage = critical, keyCertSign, cRLSign\n"
    )

    async def _do() -> None:
        await genpkey_mldsa65(root_key, passphrase)
        await req_selfsign_root(
            root_key,
            root_crt,
            subject="/C=PL/O=test/CN=test PQ Root",
            passphrase=passphrase,
            validity_days=30,
            ext_conf=root_ext,
        )
        await genpkey_mldsa65(int_key, passphrase)
        await req_sign_intermediate(
            int_key_path=int_key,
            int_csr_subject="/C=PL/O=test/CN=test PQ Intermediate",
            int_passphrase=passphrase,
            ca_cert=root_crt,
            ca_key=root_key,
            ca_passphrase=passphrase,
            out_cert=int_crt,
            validity_days=15,
            ext_conf=int_ext,
        )
        await gen_empty_crl(
            ca_cert=int_crt,
            ca_key=int_key,
            out_crl=crl_path,
            passphrase=passphrase,
            validity_days=1,
        )

    asyncio.run(_do())
    assert crl_path.exists()
    show = _run(["openssl", "crl", "-in", str(crl_path), "-noout", "-text"])
    assert show.returncode == 0, show.stderr
    assert "ML-DSA-65" in show.stdout


def test_captive_portal_serves_pq_root_pem(tmp_path: Path) -> None:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.network.captive_portal.ca_downloads import register_pq_ca_download_routes

    pq_cert = tmp_path / "root_ca_pq.crt"
    pq_cert.write_text("-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----\n")

    app = FastAPI()
    register_pq_ca_download_routes(app, pq_cert)
    client = TestClient(app)

    response = client.get("/ca-pq.pem")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/x-pem-file"
    assert "BEGIN CERTIFICATE" in response.text


def test_captive_portal_404_when_pq_disabled(tmp_path: Path) -> None:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.network.captive_portal.ca_downloads import register_pq_ca_download_routes

    app = FastAPI()
    register_pq_ca_download_routes(app, tmp_path / "nonexistent.crt")
    client = TestClient(app)

    response = client.get("/ca-pq.pem")
    assert response.status_code == 404
    assert "PQ Root CA not present" in response.text


def test_classical_chain_succeeds_when_pq_keygen_raises() -> None:
    from api.certificates.internal_ca import InternalCAManager

    mgr = InternalCAManager.__new__(InternalCAManager)
    result: dict[str, list[str]] = {
        "actions_taken": [],
        "warnings": [],
        "errors": [],
    }

    async def _do() -> None:
        with patch.object(
            mgr,
            "_create_pq_root_ca",
            new=AsyncMock(side_effect=RuntimeError("simulated PQ failure")),
        ):
            with patch.object(
                mgr,
                "_pq_root_exists",
                new=AsyncMock(return_value=False),
            ):
                with patch.object(
                    mgr,
                    "_pq_intermediate_exists",
                    new=AsyncMock(return_value=False),
                ):
                    with patch(
                        "api.certificates.openssl_cli.is_openssl_cli_pqc_available",
                        return_value=True,
                    ):
                        await mgr._ensure_pq_ca_chain(result)

    asyncio.run(_do())

    assert any("PQ CA bring-up failed" in w for w in result["warnings"]), result[
        "warnings"
    ]
    assert result["errors"] == []


@requires_openssl_pqc
def test_gen_csr_mldsa65_produces_valid_csr(pq_ca_dir: Path) -> None:
    from api.certificates.openssl_cli import gen_csr_mldsa65, genpkey_mldsa65

    key_path = pq_ca_dir / "leaf.key"
    passphrase = b"L" * 32

    async def _do() -> bytes:
        await genpkey_mldsa65(key_path, passphrase)
        return await gen_csr_mldsa65(
            key_path=key_path,
            subject="/C=PL/O=test/CN=admin-pq.gadnet",
            sans=["DNS:admin-pq.gadnet", "DNS:gadnet.local"],
            passphrase=passphrase,
        )

    csr_pem = asyncio.run(_do())
    assert b"BEGIN CERTIFICATE REQUEST" in csr_pem

    show = subprocess.run(
        ["openssl", "req", "-in", "-", "-noout", "-text", "-verify"],
        input=csr_pem,
        capture_output=True,
        timeout=10,
        check=False,
    )
    out = show.stdout.decode("utf-8", errors="replace")
    err = show.stderr.decode("utf-8", errors="replace")
    assert show.returncode == 0, err
    assert "ML-DSA-65" in out
    assert "admin-pq.gadnet" in out


@requires_openssl_pqc
def test_sign_pq_leaf_csr_validates_against_intermediate(pq_ca_dir: Path) -> None:
    from api.certificates.openssl_cli import (
        gen_csr_mldsa65,
        genpkey_mldsa65,
        req_selfsign_root,
        req_sign_intermediate,
        sign_csr_with_pq_intermediate,
    )

    root_key = pq_ca_dir / "root.key"
    root_crt = pq_ca_dir / "root.crt"
    int_key = pq_ca_dir / "int.key"
    int_crt = pq_ca_dir / "int.crt"
    leaf_key = pq_ca_dir / "leaf.key"
    leaf_crt = pq_ca_dir / "leaf.crt"
    passphrase = b"S" * 32

    root_ext = (
        "[ req ]\n"
        "distinguished_name = req_distinguished_name\n"
        "prompt = no\n\n"
        "[ req_distinguished_name ]\n"
        "[ v3_ca ]\n"
        "basicConstraints = critical, CA:TRUE, pathlen:1\n"
        "keyUsage = critical, keyCertSign, cRLSign\n"
    )
    int_ext = (
        root_ext + "[ v3_intermediate_ca ]\n"
        "basicConstraints = critical, CA:TRUE, pathlen:0\n"
        "keyUsage = critical, keyCertSign, cRLSign\n"
    )
    leaf_ext = (
        "[ v3_leaf ]\n"
        "basicConstraints = critical, CA:FALSE\n"
        "keyUsage = critical, digitalSignature, keyEncipherment\n"
        "extendedKeyUsage = serverAuth\n"
    )

    async def _do() -> bytes:
        await genpkey_mldsa65(root_key, passphrase)
        await req_selfsign_root(
            root_key,
            root_crt,
            subject="/C=PL/O=test/CN=test PQ Root",
            passphrase=passphrase,
            validity_days=30,
            ext_conf=root_ext,
        )
        await genpkey_mldsa65(int_key, passphrase)
        await req_sign_intermediate(
            int_key_path=int_key,
            int_csr_subject="/C=PL/O=test/CN=test PQ Intermediate",
            int_passphrase=passphrase,
            ca_cert=root_crt,
            ca_key=root_key,
            ca_passphrase=passphrase,
            out_cert=int_crt,
            validity_days=15,
            ext_conf=int_ext,
        )
        await genpkey_mldsa65(leaf_key, passphrase)
        csr = await gen_csr_mldsa65(
            key_path=leaf_key,
            subject="/C=PL/O=test/CN=admin-pq.gadnet",
            sans=["DNS:admin-pq.gadnet"],
            passphrase=passphrase,
        )
        return await sign_csr_with_pq_intermediate(
            csr_pem=csr,
            ca_cert=int_crt,
            ca_key=int_key,
            passphrase=passphrase,
            validity_days=7,
            ext_conf=leaf_ext,
        )

    cert_pem = asyncio.run(_do())
    leaf_crt.write_bytes(cert_pem)

    verify = _run(
        [
            "openssl",
            "verify",
            "-CAfile",
            str(root_crt),
            "-untrusted",
            str(int_crt),
            str(leaf_crt),
        ]
    )
    assert verify.returncode == 0, verify.stderr

    show = _run(["openssl", "x509", "-in", str(leaf_crt), "-noout", "-text"])
    assert show.returncode == 0, show.stderr
    assert "ML-DSA-65" in show.stdout
    assert "admin-pq.gadnet" in show.stdout
    assert "CA:FALSE" in show.stdout


def test_classical_chain_succeeds_when_pq_leaf_issuance_raises() -> None:
    from api.certificates.internal_ca import InternalCAManager

    mgr = InternalCAManager.__new__(InternalCAManager)
    result: dict[str, list[str]] = {
        "actions_taken": [],
        "warnings": [],
        "errors": [],
    }

    async def _do() -> None:
        with patch.object(
            mgr,
            "_pq_intermediate_exists",
            new=AsyncMock(return_value=True),
        ):
            with patch.object(
                mgr,
                "_create_pq_leaf_cert",
                new=AsyncMock(side_effect=RuntimeError("simulated PQ leaf failure")),
            ):
                await mgr._ensure_pq_leaf_cert(result)

    asyncio.run(_do())
    assert any("PQ leaf issuance failed" in w for w in result["warnings"]), result[
        "warnings"
    ]
    assert result["errors"] == []


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
