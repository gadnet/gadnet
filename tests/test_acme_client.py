#!/usr/bin/env python3
import pytest_asyncio

import json
import shutil
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest

from api.certificates import ACMEAccount, ACMEChallengeType, ACMEClient, ACMEOrderStatus


class TestACMEClient:

    @pytest_asyncio.fixture
    def temp_dir(self):
        temp_path = Path(tempfile.mkdtemp())
        yield temp_path
        shutil.rmtree(temp_path, ignore_errors=True)

    @pytest_asyncio.fixture
    def mock_config(self, temp_dir):
        with patch("api.certificates.acme_client.get_config") as _get_config:
            mock = _get_config.return_value
            mock.security.CERT_DIR = str(temp_dir / "certs")
            yield mock

    @pytest_asyncio.fixture
    async def acme_client(self, mock_config, temp_dir):
        client = ACMEClient(staging=True)
        client.cert_dir = temp_dir / "certs"
        client.acme_dir = temp_dir / "acme"
        client.cert_dir.mkdir(parents=True, exist_ok=True)
        client.acme_dir.mkdir(parents=True, exist_ok=True)
        return client

    @pytest.mark.asyncio
    async def test_client_initialization(self, acme_client):
        assert acme_client.staging is True
        assert acme_client.acme_url == ACMEClient.LETSENCRYPT_STAGING
        assert acme_client.cert_dir.exists()
        assert acme_client.acme_dir.exists()

    @pytest.mark.asyncio
    async def test_load_directory_success(self, acme_client):
        mock_directory = {
            "newNonce": "https://acme-staging.api.letsencrypt.org/acme/new-nonce",
            "newAccount": "https://acme-staging.api.letsencrypt.org/acme/new-account",
            "newOrder": "https://acme-staging.api.letsencrypt.org/acme/new-order",
        }

        with patch("aiohttp.ClientSession.get") as mock_get:
            mock_response = AsyncMock()
            mock_response.status = 200
            mock_response.json = AsyncMock(return_value=mock_directory)
            mock_get.return_value.__aenter__.return_value = mock_response

            directory = await acme_client._load_directory()

            assert directory == mock_directory
            assert acme_client.nonce_url == mock_directory["newNonce"]

    @pytest.mark.asyncio
    async def test_get_nonce_success(self, acme_client):
        acme_client.nonce_url = (
            "https://acme-staging.api.letsencrypt.org/acme/new-nonce"
        )

        with patch("aiohttp.ClientSession.head") as mock_head:
            mock_response = AsyncMock()
            mock_response.headers = {"Replay-Nonce": "test-nonce-12345"}
            mock_head.return_value.__aenter__.return_value = mock_response

            nonce = await acme_client._get_nonce()

            assert nonce == "test-nonce-12345"

    def test_base64_encoding(self, acme_client):
        test_data = b"Hello, World!"
        encoded = acme_client._b64_encode(test_data)

        assert isinstance(encoded, str)
        assert "=" not in encoded
        assert "+" not in encoded
        assert "/" not in encoded

    @pytest.mark.asyncio
    async def test_register_account_success(self, acme_client):
        test_email = "test@example.com"

        acme_client.directory = {
            "newAccount": "https://acme-staging.api.letsencrypt.org/acme/new-account"
        }

        with patch("aiohttp.ClientSession.post") as mock_post, patch.object(
            acme_client, "_get_nonce", return_value="test-nonce"
        ), patch.object(acme_client, "_jws_sign", return_value={"test": "jws"}):

            mock_response = AsyncMock()
            mock_response.status = 201
            mock_response.headers = {"Location": "https://acme.test/account/12345"}
            mock_post.return_value.__aenter__.return_value = mock_response

            success = await acme_client.register_account(test_email)

            assert success is True
            assert acme_client.account is not None
            assert acme_client.account.contact_email == test_email
            assert acme_client.account_key_path.exists()

    @pytest.mark.asyncio
    async def test_check_renewal_needed_expired(self, acme_client, temp_dir):
        with patch(
            "api.certificates.acme_client.x509.load_pem_x509_certificate"
        ) as mock_load:
            mock_cert = Mock()
            mock_cert.not_valid_after_utc = datetime.now(UTC) + timedelta(days=20)
            mock_load.return_value = mock_cert

            cert_path = temp_dir / "test.crt"
            cert_path.write_text("mock certificate")

            needs_renewal = await acme_client.check_renewal_needed(str(cert_path))

            assert needs_renewal is True

    @pytest.mark.asyncio
    async def test_check_renewal_needed_valid(self, acme_client, temp_dir):
        with patch(
            "api.certificates.acme_client.x509.load_pem_x509_certificate"
        ) as mock_load:
            mock_cert = Mock()
            mock_cert.not_valid_after_utc = datetime.now(UTC) + timedelta(days=60)
            mock_load.return_value = mock_cert

            cert_path = temp_dir / "test.crt"
            cert_path.write_text("mock certificate")

            needs_renewal = await acme_client.check_renewal_needed(str(cert_path))

            assert needs_renewal is False

    @pytest.mark.asyncio
    async def test_create_order_success(self, acme_client):
        domains = ["example.com", "www.example.com"]

        acme_client.directory = {
            "newOrder": "https://acme-staging.api.letsencrypt.org/acme/new-order"
        }
        acme_client.account = ACMEAccount(
            account_url="https://acme.test/account/12345",
            account_key_path=Path("/tmp/account.key"),
            contact_email="test@example.com",
            terms_agreed=True,
            created_at=datetime.now(UTC),
        )

        mock_order_data = {
            "status": "pending",
            "authorizations": [
                "https://acme.test/authz/1",
                "https://acme.test/authz/2",
            ],
            "finalize": "https://acme.test/order/1/finalize",
            "expires": "2025-10-01T00:00:00Z",
        }

        acme_post = AsyncMock(
            return_value=(
                201,
                {"Location": "https://acme.test/order/1"},
                json.dumps(mock_order_data).encode(),
            )
        )
        with patch.object(acme_client, "_acme_post", acme_post):
            order = await acme_client._create_order(domains)

            payload = acme_post.await_args.args[1]
            assert payload["identifiers"] == [
                {"type": "dns", "value": d} for d in domains
            ]
            assert acme_post.await_args.kwargs["kid"] == acme_client.account.account_url
            assert order.order_url == "https://acme.test/order/1"

            assert order is not None
            assert order.status == ACMEOrderStatus.PENDING
            assert len(order.authorizations) == 2
            assert order.domains == domains

    @pytest.mark.asyncio
    async def test_http01_challenge_validation(self, acme_client, temp_dir):
        domain = "example.com"
        challenge = {
            "type": "http-01",
            "url": "https://acme.test/challenge/1",
            "token": "test-token-12345",
        }

        acme_client.challenge_dir = temp_dir / "challenges"
        acme_client.account_key_path = temp_dir / "account.key"

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        acme_client.account_key_path.write_bytes(key_pem)

        mock_account = MagicMock()
        mock_account.account_url = "https://acme.test/account/123"
        acme_client.account = mock_account

        acme_post = AsyncMock(return_value=(200, {}, b'{"status": "valid"}'))
        with patch.object(acme_client, "_acme_post", acme_post), patch(
            "api.certificates.acme_client.asyncio.sleep", AsyncMock()
        ):
            success = await acme_client._complete_http01_challenge(domain, challenge)

        assert success is True
        assert acme_post.await_args_list[0].args[:2] == (challenge["url"], {})
        assert not (acme_client.challenge_dir / challenge["token"]).exists()

    def test_challenge_types(self):
        assert ACMEChallengeType.HTTP_01.value == "http-01"
        assert [m.value for m in ACMEChallengeType] == ["http-01"]

    def test_order_status_enum(self):
        assert ACMEOrderStatus.PENDING.value == "pending"
        assert ACMEOrderStatus.READY.value == "ready"
        assert ACMEOrderStatus.VALID.value == "valid"
        assert ACMEOrderStatus.INVALID.value == "invalid"


class TestACMEClientIntegration:

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_full_certificate_workflow(self):
        pytest.skip("Integration test - requires network and domain control")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
