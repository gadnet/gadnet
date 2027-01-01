from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path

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


@requires_openssl_pqc
def test_ocsp_respond_with_pq_intermediate_returns_signed_der(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509 import load_pem_x509_certificate
    from cryptography.x509.ocsp import OCSPRequestBuilder

    from api.certificates.openssl_cli import (
        gen_csr_mldsa65,
        genpkey_mldsa65,
        ocsp_respond_with_pq_intermediate,
        req_selfsign_root,
        req_sign_intermediate,
        sign_csr_with_pq_intermediate,
    )

    root_key = tmp_path / "root.key"
    root_crt = tmp_path / "root.crt"
    int_key = tmp_path / "int.key"
    int_crt = tmp_path / "int.crt"
    leaf_key = tmp_path / "leaf.key"
    leaf_crt = tmp_path / "leaf.crt"
    passphrase = b"O" * 32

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
        "keyUsage = critical, keyCertSign, cRLSign, digitalSignature\n"
    )
    leaf_ext = (
        "[ v3_leaf ]\n"
        "basicConstraints = critical, CA:FALSE\n"
        "keyUsage = critical, digitalSignature\n"
        "extendedKeyUsage = serverAuth\n"
    )

    async def _build() -> bytes:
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
        cert_pem = await sign_csr_with_pq_intermediate(
            csr_pem=csr,
            ca_cert=int_crt,
            ca_key=int_key,
            passphrase=passphrase,
            validity_days=7,
            ext_conf=leaf_ext,
        )
        leaf_crt.write_bytes(cert_pem)

        leaf_cert = load_pem_x509_certificate(cert_pem)
        int_cert = load_pem_x509_certificate(int_crt.read_bytes())
        req = (
            OCSPRequestBuilder()
            .add_certificate(leaf_cert, int_cert, hashes.SHA256())
            .build()
        )
        req_der = req.public_bytes(serialization.Encoding.DER)

        return await ocsp_respond_with_pq_intermediate(
            req_der=req_der,
            ca_cert=int_crt,
            ca_key=int_key,
            passphrase=passphrase,
            leaf_cert=leaf_crt,
            validity_days=1,
        )

    resp_der = asyncio.run(_build())
    assert resp_der.startswith(b"\x30")

    resp_path = tmp_path / "resp.der"
    resp_path.write_bytes(resp_der)
    show = subprocess.run(
        [
            "openssl",
            "ocsp",
            "-respin",
            str(resp_path),
            "-CAfile",
            str(root_crt),
            "-VAfile",
            str(int_crt),
            "-text",
            "-noverify",
        ],
        capture_output=True,
        timeout=10,
        check=False,
    )
    out = show.stdout.decode("utf-8", errors="replace")
    assert show.returncode == 0, show.stderr.decode("utf-8", errors="replace")
    assert "Response Status: successful" in out
    assert "Cert Status: good" in out


def test_pq_ocsp_route_returns_404_when_disabled() -> None:
    from unittest.mock import patch

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.routes.pki import pki_router

    app = FastAPI()
    app.include_router(pki_router)
    client = TestClient(app)

    class _Sec:
        PQ_LISTENER_ENABLED = False
        CA_PQ_INTERMEDIATE_CERT_PATH = "/nonexistent/int.crt"
        CA_PQ_INTERMEDIATE_KEY_PATH = "/nonexistent/int.key"
        CA_PQ_SERVER_CERT_PATH = "/nonexistent/leaf.crt"
        CA_PQ_OCSP_VALIDITY_HOURS = 24

    class _Cfg:
        security = _Sec()

    with (
        patch("api.routes.pki.get_config", return_value=_Cfg()),
        patch("api.routes.pki._", side_effect=lambda s: s),
    ):
        response = client.post("/pq-ocsp", content=b"\x30\x00")

    assert response.status_code == 404


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
