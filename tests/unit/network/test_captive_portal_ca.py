#!/usr/bin/env python3

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.network.captive_portal.ca_downloads import register_ca_download_routes

@pytest.fixture
def ca_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def ca_cert(ca_key):
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "Test GADNET Root CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "GADNET Test"),
        ]
    )
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC) + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )


@pytest.fixture
def ca_cert_pem(ca_cert):
    return ca_cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def ca_cert_path(tmp_path, ca_cert_pem):
    ca_file = tmp_path / "root_ca.crt"
    ca_file.write_bytes(ca_cert_pem)
    return ca_file


@pytest.fixture
def ca_client(ca_cert_path):
    app = FastAPI()
    register_ca_download_routes(app, ca_cert_path)
    return TestClient(app)


@pytest.fixture
def missing_ca_client(tmp_path):
    app = FastAPI()
    register_ca_download_routes(app, tmp_path / "nonexistent.pem")
    return TestClient(app)


@pytest.fixture
def corrupt_ca_client(tmp_path):
    corrupt_file = tmp_path / "corrupt_ca.pem"
    corrupt_file.write_text("NOT A VALID PEM CERTIFICATE")
    app = FastAPI()
    register_ca_download_routes(app, corrupt_file)
    return TestClient(app)


@pytest.fixture
def pki_env(tmp_path):
    app = FastAPI()

    with patch("api.network.captive_portal.pki_distribution.PKI_DIR", tmp_path):
        from api.network.captive_portal.pki_distribution import (
            register_pki_routes,
        )

        register_pki_routes(app)
        yield TestClient(app), tmp_path


class TestCaDownloads404:

    def test_pem_404(self, missing_ca_client):
        response = missing_ca_client.get("/ca.pem")
        assert response.status_code == 404
        assert "CA certificate not found" in response.text

    def test_der_404(self, missing_ca_client):
        response = missing_ca_client.get("/ca.der")
        assert response.status_code == 404
        assert "CA certificate not found" in response.text

    def test_cer_404(self, missing_ca_client):
        response = missing_ca_client.get("/ca.cer")
        assert response.status_code == 404
        assert "CA certificate not found" in response.text

    def test_crt_404(self, missing_ca_client):
        response = missing_ca_client.get("/ca.crt")
        assert response.status_code == 404
        assert "CA certificate not found" in response.text

    def test_mobileconfig_404(self, missing_ca_client):
        response = missing_ca_client.get("/ca.mobileconfig")
        assert response.status_code == 404
        assert "CA certificate not found" in response.text


class TestCaPemDownload:

    def test_pem_returns_200(self, ca_client):
        response = ca_client.get("/ca.pem")
        assert response.status_code == 200

    def test_pem_content_type(self, ca_client):
        response = ca_client.get("/ca.pem")
        assert "application/x-pem-file" in response.headers["content-type"]

    def test_pem_content_disposition(self, ca_client):
        response = ca_client.get("/ca.pem")
        disposition = response.headers["content-disposition"]
        assert "gadnet-root-ca.pem" in disposition

    def test_pem_cache_control(self, ca_client):
        response = ca_client.get("/ca.pem")
        assert response.headers["cache-control"] == "public, max-age=86400"

    def test_pem_nosniff_header(self, ca_client):
        response = ca_client.get("/ca.pem")
        assert response.headers["x-content-type-options"] == "nosniff"

    def test_pem_body_is_valid_pem(self, ca_client):
        response = ca_client.get("/ca.pem")
        body = response.content.decode("utf-8")
        assert body.startswith("-----BEGIN CERTIFICATE-----")
        assert "-----END CERTIFICATE-----" in body


class TestCaDerDownload:

    def test_der_returns_200(self, ca_client):
        response = ca_client.get("/ca.der")
        assert response.status_code == 200

    def test_der_content_type(self, ca_client):
        response = ca_client.get("/ca.der")
        assert "application/pkix-cert" in response.headers["content-type"]

    def test_der_content_disposition(self, ca_client):
        response = ca_client.get("/ca.der")
        disposition = response.headers["content-disposition"]
        assert "gadnet-root-ca.der" in disposition

    def test_der_nosniff_header(self, ca_client):
        response = ca_client.get("/ca.der")
        assert response.headers["x-content-type-options"] == "nosniff"

    def test_der_is_valid_certificate(self, ca_client):
        response = ca_client.get("/ca.der")
        cert = x509.load_der_x509_certificate(response.content)
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        assert cn == "Test GADNET Root CA"

    def test_der_matches_original_cert(self, ca_client, ca_cert):
        response = ca_client.get("/ca.der")
        expected_der = ca_cert.public_bytes(serialization.Encoding.DER)
        assert response.content == expected_der


class TestCaCerDownload:

    def test_cer_body_matches_der(self, ca_client):
        der_response = ca_client.get("/ca.der")
        cer_response = ca_client.get("/ca.cer")
        assert cer_response.content == der_response.content

    def test_cer_content_type(self, ca_client):
        response = ca_client.get("/ca.cer")
        assert "application/pkix-cert" in response.headers["content-type"]


class TestCaCrtDownload:

    def test_crt_returns_200(self, ca_client):
        response = ca_client.get("/ca.crt")
        assert response.status_code == 200

    def test_crt_content_type(self, ca_client):
        response = ca_client.get("/ca.crt")
        assert "application/x-x509-ca-cert" in response.headers["content-type"]

    def test_crt_content_disposition(self, ca_client):
        response = ca_client.get("/ca.crt")
        disposition = response.headers["content-disposition"]
        assert "gadnet-root-ca.crt" in disposition

    def test_crt_body_is_valid_pem(self, ca_client):
        response = ca_client.get("/ca.crt")
        body = response.content.decode("utf-8")
        assert body.startswith("-----BEGIN CERTIFICATE-----")


class TestCaMobileconfigDownload:

    def test_mobileconfig_returns_200(self, ca_client):
        with patch(
            "api.registration.mdm_profile.generate_root_ca_profile",
            return_value=b"<?xml version='1.0'?><plist/>",
        ):
            response = ca_client.get("/ca.mobileconfig")
            assert response.status_code == 200

    def test_mobileconfig_content_type(self, ca_client):
        with patch(
            "api.registration.mdm_profile.generate_root_ca_profile",
            return_value=b"<plist/>",
        ):
            response = ca_client.get("/ca.mobileconfig")
            content_type = response.headers["content-type"]
            assert "application/x-apple-aspen-config" in content_type

    def test_mobileconfig_cache_no_cache(self, ca_client):
        with patch(
            "api.registration.mdm_profile.generate_root_ca_profile",
            return_value=b"<plist/>",
        ):
            response = ca_client.get("/ca.mobileconfig")
            assert response.headers["cache-control"] == "no-cache"

    def test_mobileconfig_calls_generator_correctly(self, ca_client):
        mock_gen = MagicMock(return_value=b"<plist/>")
        with patch(
            "api.registration.mdm_profile.generate_root_ca_profile",
            mock_gen,
        ):
            ca_client.get("/ca.mobileconfig")
            mock_gen.assert_called_once()
            call_kwargs = mock_gen.call_args
            assert "-----BEGIN CERTIFICATE-----" in call_kwargs.kwargs.get(
                "root_ca_pem", call_kwargs.args[0] if call_kwargs.args else ""
            )


class TestCaDownloadErrors:

    def test_der_conversion_failure_with_corrupt_file(self, corrupt_ca_client):
        response = corrupt_ca_client.get("/ca.der")
        assert response.status_code == 500
        assert "Failed to convert" in response.text

    def test_mobileconfig_generation_failure(self, ca_client):
        with patch(
            "api.registration.mdm_profile.generate_root_ca_profile",
            side_effect=ValueError("Profile generation failed"),
        ):
            response = ca_client.get("/ca.mobileconfig")
            assert response.status_code == 500
            assert "Failed to generate" in response.text


class TestPkiFileServing:

    @pytest.mark.parametrize(
        ("filename", "expected_mime"),
        [
            ("root_ca.crt", "application/x-pem-file"),
            ("root_ca.crl", "application/pkix-crl"),
            ("intermediate_ca.crt", "application/x-pem-file"),
            ("intermediate_ca.crl", "application/pkix-crl"),
        ],
    )
    def test_serve_whitelisted_file(self, pki_env, filename, expected_mime):
        client, pki_dir = pki_env
        (pki_dir / filename).write_text(f"test content for {filename}")

        response = client.get(f"/pki/{filename}")
        assert response.status_code == 200
        assert expected_mime in response.headers["content-type"]

    @pytest.mark.parametrize(
        "filename",
        ["root_ca.crt", "intermediate_ca.crt"],
    )
    def test_pki_cert_cache_control(self, pki_env, filename):
        client, pki_dir = pki_env
        (pki_dir / filename).write_text("test data")

        response = client.get(f"/pki/{filename}")
        assert response.headers["cache-control"] == "public, max-age=86400"

    @pytest.mark.parametrize(
        "filename",
        ["root_ca.crl", "intermediate_ca.crl"],
    )
    def test_pki_crl_cache_control_falls_back_short(self, pki_env, filename):
        client, pki_dir = pki_env
        (pki_dir / filename).write_text("not a real CRL — parser will fail")

        response = client.get(f"/pki/{filename}")
        assert (
            response.headers["cache-control"] == "public, max-age=300, must-revalidate"
        )

    @pytest.mark.parametrize(
        "filename",
        ["root_ca.crt", "root_ca.crl", "intermediate_ca.crt", "intermediate_ca.crl"],
    )
    def test_pki_file_nosniff(self, pki_env, filename):
        client, pki_dir = pki_env
        (pki_dir / filename).write_text("test data")

        response = client.get(f"/pki/{filename}")
        assert response.headers["x-content-type-options"] == "nosniff"


class TestPkiFileSecurity:

    def test_non_whitelisted_file_rejected(self, pki_env):
        client, pki_dir = pki_env
        (pki_dir / "server.key").write_text("PRIVATE KEY DATA")

        response = client.get("/pki/server.key")
        assert response.status_code == 404
        assert "File not found" in response.text

    def test_random_filename_rejected(self, pki_env):
        client, _ = pki_env
        response = client.get("/pki/evil_file.txt")
        assert response.status_code == 404

    def test_dotdot_filename_rejected(self, pki_env):
        client, _ = pki_env
        response = client.get("/pki/..%2Fetc%2Fpasswd")
        assert response.status_code in (404, 422)

    def test_missing_whitelisted_file(self, pki_env):
        client, _ = pki_env
        response = client.get("/pki/root_ca.crt")
        assert response.status_code == 404
        assert "CA infrastructure may not be initialized" in response.text


