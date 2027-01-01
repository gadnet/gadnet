#!/usr/bin/env python3

import asyncio
import os
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import aiofiles
import aiohttp
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.ocsp import (
    OCSPCertStatus,
    OCSPRequest,
    OCSPRequestBuilder,
    load_der_ocsp_response,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, SignatureAlgorithmOID

from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.security.url_validator import (
    make_pinned_aiohttp_connector,
    validate_and_pin,
)

_MAX_CRL_BYTES = 4 * 1024 * 1024
_MAX_OCSP_BYTES = 64 * 1024
_OCSP_MAX_AGE_WITHOUT_NEXT_UPDATE = timedelta(minutes=5)
_RSA_OCSP_SIGNATURES = {
    SignatureAlgorithmOID.RSA_WITH_SHA1,
    SignatureAlgorithmOID.RSA_WITH_SHA224,
    SignatureAlgorithmOID.RSA_WITH_SHA256,
    SignatureAlgorithmOID.RSA_WITH_SHA384,
    SignatureAlgorithmOID.RSA_WITH_SHA512,
}
_ECDSA_OCSP_SIGNATURES = {
    SignatureAlgorithmOID.ECDSA_WITH_SHA1,
    SignatureAlgorithmOID.ECDSA_WITH_SHA224,
    SignatureAlgorithmOID.ECDSA_WITH_SHA256,
    SignatureAlgorithmOID.ECDSA_WITH_SHA384,
    SignatureAlgorithmOID.ECDSA_WITH_SHA512,
}


async def _read_status_response(response: aiohttp.ClientResponse, limit: int) -> bytes:
    try:
        await response.content.readexactly(limit + 1)
    except asyncio.IncompleteReadError as exc:
        return exc.partial
    raise ValueError("Revocation response exceeds size limit")


class RevocationChecker:

    def __init__(
        self,
        crl_url: str | None = None,
        ocsp_url: str | None = None,
        ocsp_timeout: int = 5,
        revocation_list_file: str | None = None,
        allow_revocation_check_failure: bool = False,
        allow_no_revocation_source: bool = False,
        ca_cert_loader: Callable[[], x509.Certificate | None] | None = None,
        issuer_status_lookup: Callable[[str], Awaitable[bool | None]] | None = None,
    ):
        self.crl_url = crl_url
        self.ocsp_url = ocsp_url
        self.ocsp_timeout = ocsp_timeout
        self.revocation_list_file = revocation_list_file
        self.allow_revocation_check_failure = allow_revocation_check_failure
        self.allow_no_revocation_source = allow_no_revocation_source
        self._ca_cert_loader = ca_cert_loader
        self._issuer_status_lookup = issuer_status_lookup

    async def check_certificate_revocation(
        self, cert: x509.Certificate, *, issuer: x509.Certificate | None = None
    ) -> bool:
        serial = str(cert.serial_number)
        try:
            if await self.check_local_revocation_list(serial):
                return False
            issuer_status = await self.check_issuer_status(serial)
            if issuer_status is False:
                return False

            accepted = issuer_status is True
            for url, check in (
                (self.crl_url, self.check_crl_revocation),
                (self.ocsp_url, self.check_ocsp_revocation),
            ):
                if not url:
                    continue
                try:
                    if not await check(cert, issuer=issuer):
                        return False
                    accepted = True
                except Exception as exc:
                    get_module_logger(__name__).error(
                        "Revocation check failed: %s", exc
                    )
                    if not self.allow_revocation_check_failure:
                        return False

            return accepted or (
                self.allow_no_revocation_source and not (self.crl_url or self.ocsp_url)
            )
        except (ValueError, TypeError, OSError, aiohttp.ClientError) as exc:
            get_module_logger(__name__).error(
                "Certificate revocation check error: %s", exc
            )
            return False

    async def check_issuer_status(self, serial_number: str) -> bool | None:
        if self._issuer_status_lookup is None:
            return None
        try:
            return await self._issuer_status_lookup(serial_number)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Issuer revocation lookup failed for {serial_number}: {e}"
            )
            return None

    async def check_local_revocation_list(self, serial_number: str) -> bool:
        try:
            if not self.revocation_list_file:
                return False

            revocation_file = Path(self.revocation_list_file)
            if not revocation_file.exists():
                return False

            async with aiofiles.open(revocation_file) as f:
                content = await f.read()
                return serial_number in content.splitlines()

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error checking local revocation list: {e}"
            )
            return False

    async def check_crl_revocation(
        self, cert: x509.Certificate, *, issuer: x509.Certificate | None = None
    ) -> bool:
        try:
            get_module_logger(__name__).debug(f"Checking CRL at: {self.crl_url}")

            pinned = await asyncio.to_thread(validate_and_pin, self.crl_url)
            if pinned is None:
                get_module_logger(__name__).warning(
                    f"SECURITY: CRL URL blocked by SSRF protection: {self.crl_url}"
                )
                return False

            connector = make_pinned_aiohttp_connector(pinned)
            async with aiohttp.ClientSession(
                connector=connector
            ) as session, session.get(
                self.crl_url,
                timeout=aiohttp.ClientTimeout(total=10),
                allow_redirects=False,
            ) as response:
                if response.status != 200:
                    get_module_logger(__name__).warning(
                        f"CRL request failed with status: {response.status}"
                    )
                    return False

                crl_data = await _read_status_response(response, _MAX_CRL_BYTES)
                return await asyncio.to_thread(
                    self.validate_crl_content, crl_data, cert, issuer=issuer
                )

        except Exception as e:
            get_module_logger(__name__).error(f"CRL check error: {e}")
            return False

    @staticmethod
    def _validate_crl_aki_against_issuer(
        crl: "x509.CertificateRevocationList", ca_cert: x509.Certificate
    ) -> bool:
        try:
            if crl.issuer != ca_cert.subject:
                return False
            try:
                aki_ext = crl.extensions.get_extension_for_class(
                    x509.AuthorityKeyIdentifier
                )
                aki_kid = aki_ext.value.key_identifier
            except x509.ExtensionNotFound:
                return True
            if aki_kid is None:
                return True
            try:
                ski_ext = ca_cert.extensions.get_extension_for_class(
                    x509.SubjectKeyIdentifier
                )
                ski_kid = ski_ext.value.digest
            except x509.ExtensionNotFound:
                return False
            return aki_kid == ski_kid
        except Exception as link_err:
            get_module_logger(__name__).error(
                f"CRL/CA linkage check raised: {link_err}. Fail-secure."
            )
            return False

    def _status_issuer(
        self, cert: x509.Certificate, issuer: x509.Certificate | None
    ) -> x509.Certificate | None:
        if issuer is None and self._ca_cert_loader is not None:
            issuer = self._ca_cert_loader()
        return issuer if issuer is not None and cert.issuer == issuer.subject else None

    @staticmethod
    def _crl_covers_certificate(
        crl: x509.CertificateRevocationList, cert: x509.Certificate
    ) -> bool:
        idp = None
        for extension in crl.extensions:
            if isinstance(extension.value, x509.DeltaCRLIndicator):
                return False
            if isinstance(extension.value, x509.IssuingDistributionPoint):
                idp = extension.value
            elif extension.critical:
                return False
        if idp is None:
            return True
        if (
            idp.indirect_crl
            or idp.only_some_reasons
            or idp.only_contains_attribute_certs
            or idp.relative_name is not None
        ):
            return False
        try:
            is_ca = cert.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value.ca
        except x509.ExtensionNotFound:
            is_ca = False
        if (is_ca and idp.only_contains_user_certs) or (
            not is_ca and idp.only_contains_ca_certs
        ):
            return False
        if idp.full_name is None:
            return True
        try:
            points = cert.extensions.get_extension_for_class(
                x509.CRLDistributionPoints
            ).value
        except x509.ExtensionNotFound:
            return False
        return any(
            point.crl_issuer is None
            and point.reasons is None
            and point.full_name is not None
            and any(name in idp.full_name for name in point.full_name)
            for point in points
        )

    def validate_crl_content(
        self,
        crl_data: bytes,
        cert: x509.Certificate,
        *,
        issuer: x509.Certificate | None = None,
    ) -> bool:
        try:
            crl = x509.load_der_x509_crl(crl_data)
            issuer = self._status_issuer(cert, issuer)
            if issuer is None or not self._validate_crl_aki_against_issuer(crl, issuer):
                return False
            try:
                if not issuer.extensions.get_extension_for_class(
                    x509.KeyUsage
                ).value.crl_sign:
                    return False
            except x509.ExtensionNotFound:
                pass
            now = datetime.now(UTC)
            if (
                crl.next_update_utc is None
                or not crl.last_update_utc <= now < crl.next_update_utc
            ):
                return False
            if not self._crl_covers_certificate(
                crl, cert
            ) or not crl.is_signature_valid(issuer.public_key()):
                return False
            return all(
                entry.serial_number != cert.serial_number
                and all(
                    not ext.critical
                    and not isinstance(ext.value, x509.CertificateIssuer)
                    for ext in entry.extensions
                )
                for entry in crl
            )
        except (
            ValueError,
            TypeError,
            UnsupportedAlgorithm,
            x509.DuplicateExtension,
        ) as exc:
            get_module_logger(__name__).warning("CRL validation failed: %s", exc)
            return False

    async def check_ocsp_revocation(
        self, cert: x509.Certificate, *, issuer: x509.Certificate | None = None
    ) -> bool:
        try:
            get_module_logger(__name__).debug(f"Checking OCSP at: {self.ocsp_url}")

            pinned = await asyncio.to_thread(validate_and_pin, self.ocsp_url)
            if pinned is None:
                get_module_logger(__name__).warning(
                    f"SECURITY: OCSP URL blocked by SSRF protection: {self.ocsp_url}"
                )
                return False

            ca_cert = self._status_issuer(cert, issuer)

            if not ca_cert:
                get_module_logger(__name__).warning(
                    "CA certificate not available for OCSP check"
                )
                return False

            builder = OCSPRequestBuilder()
            builder = builder.add_certificate(cert, ca_cert, hashes.SHA256())
            nonce = os.urandom(32)
            builder = builder.add_extension(x509.OCSPNonce(nonce), critical=False)
            request = builder.build()

            connector = make_pinned_aiohttp_connector(pinned)
            async with aiohttp.ClientSession(
                connector=connector
            ) as session, session.post(
                self.ocsp_url,
                data=request.public_bytes(serialization.Encoding.DER),
                headers={"Content-Type": "application/ocsp-request"},
                timeout=aiohttp.ClientTimeout(total=self.ocsp_timeout),
                allow_redirects=False,
            ) as response:
                if response.status != 200:
                    get_module_logger(__name__).warning(
                        f"OCSP request failed with status: {response.status}"
                    )
                    return False

                response_data = await _read_status_response(response, _MAX_OCSP_BYTES)
                return await asyncio.to_thread(
                    self.validate_ocsp_response,
                    response_data,
                    cert,
                    ca_cert=ca_cert,
                    expected_nonce=nonce,
                    expected_request=request,
                )

        except Exception as e:
            get_module_logger(__name__).error(f"OCSP check error: {e}")
            return False

    def validate_ocsp_response(
        self,
        response_data: bytes,
        cert: x509.Certificate,
        ca_cert: x509.Certificate | None = None,
        expected_nonce: bytes | None = None,
        *,
        expected_request: OCSPRequest | None = None,
    ) -> bool:
        try:
            response = load_der_ocsp_response(response_data)
            issuer = self._status_issuer(cert, ca_cert)
            if (
                issuer is None
                or response.response_status != x509.ocsp.OCSPResponseStatus.SUCCESSFUL
            ):
                return False
            responses = tuple(response.responses)
            if len(responses) != 1 or any(
                ext.critical
                for ext in (*response.extensions, *response.single_extensions)
            ):
                return False
            single = responses[0]
            request = (
                expected_request
                or OCSPRequestBuilder()
                .add_certificate(cert, issuer, single.hash_algorithm)
                .build()
            )
            if (
                single.serial_number != request.serial_number
                or single.hash_algorithm.name != request.hash_algorithm.name
                or single.issuer_name_hash != request.issuer_name_hash
                or single.issuer_key_hash != request.issuer_key_hash
            ):
                return False
            now = datetime.now(UTC)
            expires = single.next_update_utc or (
                single.this_update_utc + _OCSP_MAX_AGE_WITHOUT_NEXT_UPDATE
            )
            if not single.this_update_utc <= response.produced_at_utc <= now < expires:
                return False
            if expected_nonce is not None and not self._verify_ocsp_nonce(
                response, expected_nonce
            ):
                return False
            return (
                single.certificate_status is OCSPCertStatus.GOOD
                and self._verify_ocsp_response_signature(response, issuer)
            )
        except (
            ValueError,
            TypeError,
            UnsupportedAlgorithm,
            x509.DuplicateExtension,
        ) as exc:
            get_module_logger(__name__).warning(
                "OCSP response validation failed: %s", exc
            )
            return False

    @staticmethod
    def _authorized_ocsp_responder(
        candidate: x509.Certificate, issuer: x509.Certificate, produced_at: datetime
    ) -> bool:
        if candidate == issuer:
            return True
        now = datetime.now(UTC)
        if (
            not candidate.not_valid_before_utc
            <= produced_at
            <= now
            <= candidate.not_valid_after_utc
        ):
            return False
        try:
            eku = candidate.extensions.get_extension_for_class(
                x509.ExtendedKeyUsage
            ).value
            if ExtendedKeyUsageOID.OCSP_SIGNING not in eku:
                return False
            if any(
                ext.critical and isinstance(ext.value, x509.UnrecognizedExtension)
                for ext in candidate.extensions
            ):
                return False
            candidate.verify_directly_issued_by(issuer)
            try:
                return candidate.extensions.get_extension_for_class(
                    x509.KeyUsage
                ).value.digital_signature
            except x509.ExtensionNotFound:
                return True
        except (
            x509.ExtensionNotFound,
            InvalidSignature,
            ValueError,
            TypeError,
            UnsupportedAlgorithm,
        ):
            return False

    @staticmethod
    def _verify_ocsp_response_signature(
        ocsp_response: "x509.ocsp.OCSPResponse", ca_cert: x509.Certificate
    ) -> bool:
        sig_hash = ocsp_response.signature_hash_algorithm
        if sig_hash is None:
            return False
        oid = ocsp_response.signature_algorithm_oid
        for candidate in (ca_cert, *ocsp_response.certificates):
            try:
                pub = candidate.public_key()
                if ocsp_response.responder_name is not None:
                    if ocsp_response.responder_name != candidate.subject:
                        continue
                elif (
                    ocsp_response.responder_key_hash
                    != x509.SubjectKeyIdentifier.from_public_key(pub).digest
                ):
                    continue
                if not RevocationChecker._authorized_ocsp_responder(
                    candidate, ca_cert, ocsp_response.produced_at_utc
                ):
                    continue
                if isinstance(pub, rsa.RSAPublicKey) and oid in _RSA_OCSP_SIGNATURES:
                    pub.verify(
                        ocsp_response.signature,
                        ocsp_response.tbs_response_bytes,
                        padding.PKCS1v15(),
                        sig_hash,
                    )
                elif (
                    isinstance(pub, ec.EllipticCurvePublicKey)
                    and oid in _ECDSA_OCSP_SIGNATURES
                ):
                    pub.verify(
                        ocsp_response.signature,
                        ocsp_response.tbs_response_bytes,
                        ec.ECDSA(sig_hash),
                    )
                else:
                    continue
                return True
            except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
                continue
        return False

    @staticmethod
    def _verify_ocsp_nonce(
        ocsp_response: "x509.ocsp.OCSPResponse", expected_nonce: bytes
    ) -> bool:
        try:
            ext = ocsp_response.extensions.get_extension_for_class(x509.OCSPNonce)
        except x509.ExtensionNotFound:
            return False
        return bytes(ext.value.nonce) == bytes(expected_nonce)


__all__ = ["RevocationChecker"]
