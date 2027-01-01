#!/usr/bin/env python3

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from enum import Enum
from pathlib import Path
from typing import Any

import aiofiles
import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

from ..core.config import _get_system_value, get_config
from ..core.exceptions import NetworkError, SecurityError, ValidationError
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.security.crypto_utils import CryptoUtils
from ..infrastructure.security.url_validator import make_hardened_aiohttp_connector

_audit_silent_logger = get_module_logger(__name__)


class ACMEChallengeType(Enum):

    HTTP_01 = "http-01"


class ACMEOrderStatus(Enum):

    PENDING = "pending"
    READY = "ready"
    PROCESSING = "processing"
    VALID = "valid"
    INVALID = "invalid"


@dataclass
class ACMEAccount:

    account_url: str
    account_key_path: Path
    contact_email: str
    terms_agreed: bool
    created_at: datetime


@dataclass
class ACMEOrder:

    order_url: str
    status: ACMEOrderStatus
    domains: list[str]
    authorizations: list[str]
    finalize_url: str
    certificate_url: str | None = None
    expires: datetime | None = None


class ACMEClient:

    LETSENCRYPT_PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory"
    LETSENCRYPT_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"

    CHALLENGE_TIMEOUT_SECONDS = 300
    MAX_AUTHORIZATION_ATTEMPTS = 3
    RENEWAL_DAYS_BEFORE_EXPIRY = 30

    HTTP_TIMEOUT = aiohttp.ClientTimeout(total=30, connect=10)

    def __init__(self, staging: bool = False):
        self.staging = staging
        self.acme_url = (
            self.LETSENCRYPT_STAGING if staging else self.LETSENCRYPT_PRODUCTION
        )

        self.cert_dir = Path(
            getattr(get_config().security, "CERT_DIR", "/etc/gadnet/certs")
        )
        self.cert_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        self.acme_dir = self.cert_dir / "acme"
        self.acme_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        self.account_key_path = self.acme_dir / "account.key"
        self.account_info_path = self.acme_dir / "account.json"

        self.challenge_dir = Path("/var/www/.well-known/acme-challenge")

        self.directory: dict[str, Any] | None = None
        self.nonce_url: str | None = None
        self.nonces: list[str] = []

        self.account: ACMEAccount | None = None

        self.crypto = CryptoUtils()

        self._shared_connector: aiohttp.TCPConnector | None = None

        get_module_logger(__name__).info(
            f"ACME client initialized ({'STAGING' if staging else 'PRODUCTION'})"
        )

    def _get_shared_connector(self) -> aiohttp.TCPConnector:
        if self._shared_connector is None or self._shared_connector.closed:
            self._shared_connector = make_hardened_aiohttp_connector()
        return self._shared_connector

    async def close(self) -> None:
        if self._shared_connector is not None and not self._shared_connector.closed:
            await self._shared_connector.close()
        self._shared_connector = None

    async def initialize(self) -> bool:
        try:
            await self._load_directory()

            if self.account_key_path.exists():
                await self._load_account()
            else:
                get_module_logger(__name__).info(
                    "No ACME account found. Call register_account() to create one."
                )

            get_module_logger(__name__).info("ACME client initialized successfully")
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"ACME client initialization failed: {e}")
            return False

    async def _load_directory(self) -> dict[str, Any]:
        try:
            async with aiohttp.ClientSession(
                connector=self._get_shared_connector(),
                connector_owner=False,
                timeout=self.HTTP_TIMEOUT,
            ) as session:
                async with session.get(self.acme_url) as response:
                    if response.status != 200:
                        raise NetworkError(
                            f"Failed to load ACME directory: {response.status}"
                        )

                    self.directory = await response.json()

                    self.nonce_url = self.directory.get("newNonce")

                    get_module_logger(__name__).debug(
                        f"ACME directory loaded from {self.acme_url}"
                    )
                    return self.directory

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to load ACME directory: {e}")
            raise

    async def _get_nonce(self) -> str:
        if self.nonces:
            return self.nonces.pop()

        try:
            async with aiohttp.ClientSession(
                connector=self._get_shared_connector(),
                connector_owner=False,
                timeout=self.HTTP_TIMEOUT,
            ) as session:
                async with session.head(self.nonce_url) as response:
                    nonce = response.headers.get("Replay-Nonce")
                    if not nonce:
                        raise SecurityError("No nonce in response")
                    return nonce

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get nonce: {e}")
            raise

    def _harvest_nonce(self, headers: dict[str, str]) -> None:
        nonce = headers.get("Replay-Nonce")
        if nonce:
            self.nonces.append(nonce)

    def _b64_encode(self, data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")

    async def _build_external_account_binding(
        self, account_jwk: dict[str, Any], new_account_url: str
    ) -> dict[str, str] | None:
        eab_kid = _get_system_value("ACME_EAB_KID", "").strip()
        eab_key_path = _get_system_value("ACME_EAB_HMAC_KEY_PATH", "").strip()
        if not eab_kid or not eab_key_path:
            return None

        key_path = Path(eab_key_path)
        if not key_path.exists():
            raise SecurityError(
                f"ACME_EAB_KID is set but ACME_EAB_HMAC_KEY_PATH "
                f"{eab_key_path!r} does not exist"
            )
        try:
            async with aiofiles.open(key_path, "rb") as fh:
                raw = (await fh.read()).strip()
        except OSError as exc:
            raise SecurityError(f"Failed to read EAB HMAC key: {exc}") from exc

        try:
            pad = b"=" * (-len(raw) % 4)
            eab_hmac_key = base64.urlsafe_b64decode(raw + pad)
        except (binascii.Error, ValueError) as exc:
            raise SecurityError(
                f"EAB HMAC key at {eab_key_path!r} is not valid base64url"
            ) from exc

        protected = {
            "alg": "HS256",
            "kid": eab_kid,
            "url": new_account_url,
        }
        protected_b64 = self._b64_encode(json.dumps(protected).encode())
        payload_b64 = self._b64_encode(json.dumps(account_jwk).encode())
        signing_input = f"{protected_b64}.{payload_b64}".encode()
        signature = hmac.new(eab_hmac_key, signing_input, hashlib.sha256).digest()
        return {
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": self._b64_encode(signature),
        }

    async def _acme_post(
        self,
        url: str,
        payload: dict[str, Any] | None,
        kid: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        headers = {"Content-Type": "application/jose+json"}

        async def _single_attempt() -> tuple[int, dict[str, str], bytes]:
            jws = await self._jws_sign(payload, url, kid=kid)
            async with aiohttp.ClientSession(
                connector=self._get_shared_connector(),
                connector_owner=False,
                timeout=self.HTTP_TIMEOUT,
            ) as session:
                async with session.post(url, json=jws, headers=headers) as response:
                    body = await response.read()
                    return (
                        response.status,
                        dict(response.headers),
                        body,
                    )

        status, resp_headers, body = await _single_attempt()
        self._harvest_nonce(resp_headers)

        if status in (429, 503):
            delay = self._retry_after_delay(resp_headers, -1.0)
            if delay >= 0:
                get_module_logger(__name__).info(
                    f"ACME {status} from {url}; honouring Retry-After={delay}s"
                )
                await asyncio.sleep(delay)
                status, resp_headers, body = await _single_attempt()
                self._harvest_nonce(resp_headers)

        if 400 <= status < 500:
            try:
                problem = json.loads(body.decode("utf-8")) if body else {}
            except (ValueError, UnicodeDecodeError):
                problem = {}
            problem_type = problem.get("type", "") if isinstance(problem, dict) else ""
            if problem_type == "urn:ietf:params:acme:error:badNonce":
                get_module_logger(__name__).warning(
                    f"ACME badNonce from {url}; retrying once with fresh nonce"
                )
                status, resp_headers, body = await _single_attempt()
                self._harvest_nonce(resp_headers)

        return status, resp_headers, body

    @staticmethod
    def _retry_after_delay(headers: dict[str, str], default: float) -> float:
        raw = next((v for k, v in headers.items() if k.lower() == "retry-after"), None)
        if not raw:
            return default
        try:
            value = raw.strip()
            if value.isascii() and value.isdecimal():
                parsed = float(int(value))
            else:
                retry_at = parsedate_to_datetime(value)
                if retry_at.tzinfo is None:
                    return default
                parsed = max(0.0, (retry_at - datetime.now(UTC)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            return default
        return max(default, parsed)

    def _account_jwk(
        self,
        private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    ) -> dict[str, str]:
        if isinstance(private_key, ec.EllipticCurvePrivateKey):
            curve = private_key.curve
            if not isinstance(curve, ec.SECP256R1):
                raise SecurityError(
                    f"Unsupported EC curve for ACME account key: {curve.name}"
                )
            public_numbers = private_key.public_key().public_numbers()
            byte_len = 32
            return {
                "crv": "P-256",
                "kty": "EC",
                "x": self._b64_encode(public_numbers.x.to_bytes(byte_len, "big")),
                "y": self._b64_encode(public_numbers.y.to_bytes(byte_len, "big")),
            }

        if isinstance(private_key, rsa.RSAPrivateKey):
            public_numbers = private_key.public_key().public_numbers()
            return {
                "e": self._b64_encode(
                    public_numbers.e.to_bytes(
                        (public_numbers.e.bit_length() + 7) // 8, "big"
                    )
                ),
                "kty": "RSA",
                "n": self._b64_encode(
                    public_numbers.n.to_bytes(
                        (public_numbers.n.bit_length() + 7) // 8, "big"
                    )
                ),
            }

        raise SecurityError(
            f"Unsupported ACME account key type: {type(private_key).__name__}"
        )

    async def _jws_sign(
        self, payload: dict[str, Any] | None, url: str, kid: str | None = None
    ) -> dict[str, Any]:
        try:
            async with aiofiles.open(self.account_key_path, "rb") as f:
                key_data = await f.read()

            private_key = serialization.load_pem_private_key(key_data, password=None)

            if isinstance(private_key, ec.EllipticCurvePrivateKey):
                alg = "ES256"
            elif isinstance(private_key, rsa.RSAPrivateKey):
                alg = "RS256"
            else:
                raise SecurityError(
                    f"Unsupported ACME account key type: "
                    f"{type(private_key).__name__}"
                )

            nonce = await self._get_nonce()

            protected: dict[str, Any] = {"alg": alg, "nonce": nonce, "url": url}

            if kid:
                protected["kid"] = kid
            else:
                protected["jwk"] = self._account_jwk(private_key)

            protected_b64 = self._b64_encode(json.dumps(protected).encode())

            payload_b64 = (
                self._b64_encode(json.dumps(payload).encode())
                if payload is not None
                else ""
            )

            signature_input = f"{protected_b64}.{payload_b64}".encode()
            if alg == "ES256":
                der_sig = private_key.sign(signature_input, ec.ECDSA(hashes.SHA256()))
                r_int, s_int = decode_dss_signature(der_sig)
                signature = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")
            else:
                signature = private_key.sign(
                    signature_input, padding.PKCS1v15(), hashes.SHA256()
                )
            signature_b64 = self._b64_encode(signature)

            return {
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": signature_b64,
            }

        except Exception as e:
            get_module_logger(__name__).error(f"JWS signing failed: {e}")
            raise

    async def register_account(self, email: str, agree_tos: bool = True) -> bool:
        try:
            if not self.account_key_path.exists():
                get_module_logger(__name__).info(
                    "Generating ACME account key (ES256 / P-256)..."
                )
                private_key = await asyncio.to_thread(
                    ec.generate_private_key,
                    ec.SECP256R1(),
                )

                key_pem = private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )

                async with aiofiles.open(self.account_key_path, "wb") as f:
                    await f.write(key_pem)

                os.chmod(self.account_key_path, 0o600)
                get_module_logger(__name__).info("Account key generated (ES256)")

            payload = {
                "termsOfServiceAgreed": agree_tos,
                "contact": [f"mailto:{email}"],
            }

            new_account_url = self.directory["newAccount"]

            if self.account_key_path.exists():
                async with aiofiles.open(self.account_key_path, "rb") as _key_fh:
                    _key_data = await _key_fh.read()
                _account_priv = serialization.load_pem_private_key(
                    _key_data, password=None
                )
                _account_jwk = self._account_jwk(_account_priv)
                eab = await self._build_external_account_binding(
                    _account_jwk, new_account_url
                )
                if eab is not None:
                    payload["externalAccountBinding"] = eab

            status, resp_headers, body = await self._acme_post(
                new_account_url, payload, kid=None
            )
            if status not in (200, 201):
                error_text = body.decode("utf-8", errors="replace")
                raise SecurityError(
                    f"Account registration failed: {status} - {error_text}"
                )

            account_url = resp_headers.get("Location")
            if not account_url:
                raise SecurityError("No account URL in response")

            created_at = datetime.now(UTC)
            account_info = {
                "account_url": account_url,
                "contact_email": email,
                "terms_agreed": agree_tos,
                "created_at": created_at.isoformat(),
                "staging": self.staging,
            }

            async with aiofiles.open(self.account_info_path, "w") as f:
                await f.write(json.dumps(account_info, indent=2))

            os.chmod(self.account_info_path, 0o600)

            self.account = ACMEAccount(
                account_url=account_url,
                account_key_path=self.account_key_path,
                contact_email=email,
                terms_agreed=agree_tos,
                created_at=created_at,
            )

            get_module_logger(__name__).info(f"ACME account registered: {email}")
            get_module_logger(__name__).info(f"   Account URL: {account_url}")
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Account registration failed: {e}")
            return False

    async def _load_account(self) -> bool:
        try:
            if not self.account_info_path.exists():
                return False

            async with aiofiles.open(self.account_info_path) as f:
                account_info = json.loads(await f.read())

            self.account = ACMEAccount(
                account_url=account_info["account_url"],
                account_key_path=self.account_key_path,
                contact_email=account_info["contact_email"],
                terms_agreed=account_info["terms_agreed"],
                created_at=datetime.fromisoformat(account_info["created_at"]),
            )

            get_module_logger(__name__).info(
                f"ACME account loaded: {self.account.contact_email}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to load account: {e}")
            return False

    async def request_certificate(
        self,
        domains: list[str],
        challenge_type: ACMEChallengeType = ACMEChallengeType.HTTP_01,
    ) -> str | None:
        if not self.account:
            get_module_logger(__name__).error(
                "No ACME account. Call register_account() first."
            )
            return None

        try:
            get_module_logger(__name__).info(
                f"Requesting certificate for domains: {', '.join(domains)}"
            )

            order = await self._create_order(domains)
            if not order:
                return None

            for auth_url in order.authorizations:
                success = await self._complete_authorization(auth_url, challenge_type)
                if not success:
                    get_module_logger(__name__).error(
                        f"Authorization failed for {auth_url}"
                    )
                    return None

            order = await self._wait_for_order_ready(order.order_url)
            if not order or order.status != ACMEOrderStatus.READY:
                get_module_logger(__name__).error(
                    "Order not ready after authorizations"
                )
                return None

            cert_path = await self._finalize_order(order, domains)
            if not cert_path:
                return None

            get_module_logger(__name__).info(
                f"✅ Certificate issued successfully: {cert_path}"
            )
            return cert_path

        except Exception as e:
            get_module_logger(__name__).error(f"Certificate request failed: {e}")
            return None

    async def _create_order(self, domains: list[str]) -> ACMEOrder | None:
        try:
            payload = {
                "identifiers": [{"type": "dns", "value": domain} for domain in domains]
            }

            new_order_url = self.directory["newOrder"]
            status, resp_headers, body = await self._acme_post(
                new_order_url, payload, kid=self.account.account_url
            )
            if status != 201:
                error_text = body.decode("utf-8", errors="replace")
                raise SecurityError(f"Order creation failed: {status} - {error_text}")

            order_data = json.loads(body.decode("utf-8"))
            order_url = resp_headers.get("Location")

            order = ACMEOrder(
                order_url=order_url,
                status=ACMEOrderStatus(order_data["status"]),
                domains=domains,
                authorizations=order_data["authorizations"],
                finalize_url=order_data["finalize"],
                expires=(
                    datetime.fromisoformat(order_data["expires"].replace("Z", "+00:00"))
                    if "expires" in order_data
                    else None
                ),
            )

            get_module_logger(__name__).debug(f"Order created: {order_url}")
            return order

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to create order: {e}")
            return None

    async def _complete_authorization(
        self, auth_url: str, challenge_type: ACMEChallengeType
    ) -> bool:
        try:
            status, _resp_headers, body = await self._acme_post(
                auth_url, None, kid=self.account.account_url
            )
            if status != 200:
                raise SecurityError(f"Failed to get authorization: {status}")

            auth_data = json.loads(body.decode("utf-8"))

            domain = auth_data["identifier"]["value"]
            challenges = auth_data["challenges"]

            challenge = next(
                (c for c in challenges if c["type"] == challenge_type.value), None
            )
            if not challenge:
                raise ValidationError(
                    f"Challenge type {challenge_type.value} not available"
                )

            if challenge_type == ACMEChallengeType.HTTP_01:
                success = await self._complete_http01_challenge(domain, challenge)
            else:
                raise ValidationError(f"Unsupported challenge type: {challenge_type}")

            return success

        except Exception as e:
            get_module_logger(__name__).error(f"Authorization failed: {e}")
            return False

    async def _complete_http01_challenge(
        self, domain: str, challenge: dict[str, Any]
    ) -> bool:
        try:
            token = challenge["token"]

            async with aiofiles.open(self.account_key_path, "rb") as f:
                key_data = await f.read()

            private_key = serialization.load_pem_private_key(key_data, password=None)

            jwk = self._account_jwk(private_key)
            jwk_thumbprint = hashlib.sha256(
                json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode()
            ).digest()

            key_authorization = f"{token}.{self._b64_encode(jwk_thumbprint)}"

            self.challenge_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
            challenge_file = self.challenge_dir / token

            async with aiofiles.open(challenge_file, "w") as f:
                await f.write(key_authorization)

            os.chmod(challenge_file, 0o644)

            get_module_logger(__name__).info(
                f"HTTP-01 challenge file created for {domain}"
            )

            challenge_url = challenge["url"]
            status, notify_headers, _body = await self._acme_post(
                challenge_url, {}, kid=self.account.account_url
            )
            if status != 200:
                raise SecurityError(f"Challenge notification failed: {status}")

            await asyncio.sleep(self._retry_after_delay(notify_headers, 2.0))

            for _ in range(self.MAX_AUTHORIZATION_ATTEMPTS):
                _status, poll_headers, body = await self._acme_post(
                    challenge_url, None, kid=self.account.account_url
                )
                challenge_status = json.loads(body.decode("utf-8"))

                if challenge_status["status"] == "valid":
                    get_module_logger(__name__).info(
                        f"✅ HTTP-01 challenge validated for {domain}"
                    )

                    try:
                        challenge_file.unlink()
                    except OSError as _silent_err:
                        _audit_silent_logger.debug(
                            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                        )

                    return True

                if challenge_status["status"] == "invalid":
                    get_module_logger(__name__).error(
                        f"Challenge validation failed for {domain}: {challenge_status.get('error')}"
                    )
                    return False

                await asyncio.sleep(self._retry_after_delay(poll_headers, 5.0))

            get_module_logger(__name__).error(
                f"Challenge validation timeout for {domain}"
            )
            return False

        except Exception as e:
            get_module_logger(__name__).error(f"HTTP-01 challenge failed: {e}")
            return False

    async def _wait_for_order_ready(
        self, order_url: str, timeout: int = 60
    ) -> ACMEOrder | None:
        try:
            start_time = asyncio.get_event_loop().time()

            while asyncio.get_event_loop().time() - start_time < timeout:
                status, poll_headers, body = await self._acme_post(
                    order_url, None, kid=self.account.account_url
                )
                if status != 200:
                    raise SecurityError(f"Failed to check order: {status}")

                order_data = json.loads(body.decode("utf-8"))

                status = ACMEOrderStatus(order_data["status"])

                if status == ACMEOrderStatus.READY:
                    return ACMEOrder(
                        order_url=order_url,
                        status=status,
                        domains=[],
                        authorizations=order_data["authorizations"],
                        finalize_url=order_data["finalize"],
                        certificate_url=order_data.get("certificate"),
                    )

                if status == ACMEOrderStatus.INVALID:
                    get_module_logger(__name__).error("Order became invalid")
                    return None

                await asyncio.sleep(self._retry_after_delay(poll_headers, 2.0))

            get_module_logger(__name__).error("Timeout waiting for order to be ready")
            return None

        except Exception as e:
            get_module_logger(__name__).error(f"Error waiting for order: {e}")
            return None

    async def _finalize_order(self, order: ACMEOrder, domains: list[str]) -> str | None:
        try:
            private_key = await asyncio.to_thread(
                rsa.generate_private_key, public_exponent=65537, key_size=2048
            )

            csr_builder = x509.CertificateSigningRequestBuilder()
            csr_builder = csr_builder.subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0])])
            )

            csr_builder = csr_builder.add_extension(
                x509.SubjectAlternativeName(
                    [x509.DNSName(domain) for domain in domains]
                ),
                critical=False,
            )

            csr = csr_builder.sign(private_key, hashes.SHA256())
            csr_der = csr.public_bytes(serialization.Encoding.DER)

            payload = {"csr": self._b64_encode(csr_der)}

            status, finalize_headers, body = await self._acme_post(
                order.finalize_url, payload, kid=self.account.account_url
            )
            if status != 200:
                raise SecurityError(f"Finalization failed: {status}")

            finalized_order = json.loads(body.decode("utf-8"))

            certificate_url = finalized_order.get("certificate")
            if not certificate_url:
                first_delay = self._retry_after_delay(finalize_headers, 2.0)
                for attempt in range(10):
                    await asyncio.sleep(first_delay if attempt == 0 else 2.0)
                    order = await self._wait_for_order_ready(
                        order.order_url, timeout=10
                    )
                    if order and order.certificate_url:
                        certificate_url = order.certificate_url
                        break

            if not certificate_url:
                raise SecurityError("Certificate URL not available")

            status, _resp_headers, body = await self._acme_post(
                certificate_url, None, kid=self.account.account_url
            )
            if status != 200:
                raise SecurityError(f"Certificate download failed: {status}")

            certificate_pem = body.decode("utf-8")

            timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
            cert_file = self.cert_dir / f"letsencrypt_{timestamp}.crt"
            key_file = self.cert_dir / f"letsencrypt_{timestamp}.key"

            async with aiofiles.open(cert_file, "w") as f:
                await f.write(certificate_pem)

            os.chmod(cert_file, 0o644)

            key_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )

            async with aiofiles.open(key_file, "wb") as f:
                await f.write(key_pem)

            os.chmod(key_file, 0o600)

            get_module_logger(__name__).info("Certificate and key saved:")
            get_module_logger(__name__).info(f"  Certificate: {cert_file}")
            get_module_logger(__name__).info(f"  Private key: {key_file}")

            return str(cert_file)

        except Exception as e:
            get_module_logger(__name__).error(f"Order finalization failed: {e}")
            return None

    async def check_renewal_needed(self, cert_path: str) -> bool:
        try:
            async with aiofiles.open(cert_path, "rb") as f:
                cert_data = await f.read()

            certificate = x509.load_pem_x509_certificate(cert_data)

            days_until_expiry = (
                certificate.not_valid_after_utc - datetime.now(UTC)
            ).days

            if days_until_expiry <= self.RENEWAL_DAYS_BEFORE_EXPIRY:
                get_module_logger(__name__).info(
                    f"Certificate renewal needed (expires in {days_until_expiry} days)"
                )
                return True

            get_module_logger(__name__).debug(
                f"Certificate valid for {days_until_expiry} more days"
            )
            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to check certificate expiration: {e}"
            )
            return False


acme_client: ACMEClient | None = None
