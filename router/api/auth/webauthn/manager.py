#!/usr/bin/env python3

import asyncio
import base64
import hashlib
import itertools
import json
import secrets
import struct
from datetime import UTC, datetime
from time import monotonic
from typing import TYPE_CHECKING, Any, TypeAlias, cast

from ...core.config import get_config
from ...core.database import db
from ...core.exceptions import WebAuthnError
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
from ...infrastructure.security.crypto_utils import (
    CryptoUtils,
    hash_password_async,
    verify_password_async,
)
from ..models import User, WebAuthnCredential

_logger = get_module_logger(__name__)

from ..schemas import WebAuthnAuthenticationResponse, WebAuthnRegistrationResponse
from ..security_lock import account_lock, webauthn_storage_lock
from .atomic import AtomicKeyMissing, atomic_update_with_retry
from .crypto import extract_public_key_from_attestation

from .utils import (
    apply_backward_compatibility,
    create_webauthn_validation_result,
    hash_ceremony_binding,
    safe_json_loads,
)

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
    from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes
    from cryptography.hazmat.primitives.hashes import HashAlgorithm
    from cryptography.x509 import Certificate

    _AssertionPublicKey: TypeAlias = (  # noqa: UP040
        EllipticCurvePublicKey | Ed25519PublicKey | RSAPublicKey
    )


_COSE_ES256 = -7
_COSE_EDDSA = -8
_COSE_ES384 = -35
_COSE_ES512 = -36
_COSE_RS256 = -257
_COSE_RS1 = -65535

_TPM_ALG_RSA = 0x0001
_TPM_ALG_SHA1 = 0x0004
_TPM_ALG_SHA256 = 0x000B
_TPM_ALG_SHA384 = 0x000C
_TPM_ALG_SHA512 = 0x000D
_TPM_ALG_NULL = 0x0010
_TPM_ALG_ECDSA = 0x0018
_TPM_ALG_ECC = 0x0023

_TPM_ECC_NIST_P256 = 0x0003
_TPM_ECC_NIST_P384 = 0x0004
_TPM_ECC_NIST_P521 = 0x0005


def _cose_alg_to_hashlib(alg: int):
    import hashlib

    if alg in (_COSE_ES256, _COSE_RS256):
        return hashlib.sha256
    if alg == _COSE_ES384:
        return hashlib.sha384
    if alg == _COSE_ES512:
        return hashlib.sha512
    if alg == _COSE_RS1:
        return hashlib.sha1
    raise ValueError(f"Unsupported COSE algorithm for hash mapping: {alg}")


def _tpm_alg_to_hashlib(tpm_alg: int):
    import hashlib

    if tpm_alg == _TPM_ALG_SHA256:
        return hashlib.sha256
    if tpm_alg == _TPM_ALG_SHA384:
        return hashlib.sha384
    if tpm_alg == _TPM_ALG_SHA512:
        return hashlib.sha512
    if tpm_alg == _TPM_ALG_SHA1:
        return hashlib.sha1
    raise ValueError(f"Unsupported TPM hash alg: 0x{tpm_alg:04x}")


def _read_tpm2b(buf: memoryview, offset: int) -> tuple[bytes, int]:
    if offset + 2 > len(buf):
        raise ValueError("Truncated TPM2B size header")
    size = int.from_bytes(buf[offset : offset + 2], "big")
    start = offset + 2
    end = start + size
    if end > len(buf):
        raise ValueError(f"Truncated TPM2B body (size={size})")
    return bytes(buf[start:end]), end


def _parse_tpm_pub_area(pub_area: bytes) -> dict:
    buf = memoryview(pub_area)
    o = 0
    if len(buf) < 8:
        raise ValueError("pubArea too short for header")
    type_ = int.from_bytes(buf[o : o + 2], "big")
    o += 2
    name_alg = int.from_bytes(buf[o : o + 2], "big")
    o += 2
    object_attrs = int.from_bytes(buf[o : o + 4], "big")
    o += 4
    auth_policy, o = _read_tpm2b(buf, o)
    parameters: dict[str, int | bytes] = {}
    unique: dict[str, bytes | int] = {}

    if type_ == _TPM_ALG_RSA:
        if o + 2 > len(buf):
            raise ValueError("RSA parms truncated at symmetric.algorithm")
        sym_alg = int.from_bytes(buf[o : o + 2], "big")
        o += 2
        if sym_alg != _TPM_ALG_NULL:
            if o + 4 > len(buf):
                raise ValueError("RSA symmetric details truncated")
            o += 4
        if o + 2 > len(buf):
            raise ValueError("RSA scheme truncated")
        scheme_alg = int.from_bytes(buf[o : o + 2], "big")
        o += 2
        if scheme_alg != _TPM_ALG_NULL:
            if o + 2 > len(buf):
                raise ValueError("RSA scheme details truncated")
            o += 2
        if o + 6 > len(buf):
            raise ValueError("RSA keyBits/exponent truncated")
        key_bits = int.from_bytes(buf[o : o + 2], "big")
        o += 2
        exponent_raw = int.from_bytes(buf[o : o + 4], "big")
        o += 4
        exponent = exponent_raw if exponent_raw != 0 else 65537
        parameters = {"keyBits": key_bits, "exponent": exponent}
        modulus, o = _read_tpm2b(buf, o)
        unique = {"modulus": modulus}
    elif type_ == _TPM_ALG_ECC:
        if o + 2 > len(buf):
            raise ValueError("ECC parms truncated at symmetric.algorithm")
        sym_alg = int.from_bytes(buf[o : o + 2], "big")
        o += 2
        if sym_alg != _TPM_ALG_NULL:
            if o + 4 > len(buf):
                raise ValueError("ECC symmetric details truncated")
            o += 4
        if o + 2 > len(buf):
            raise ValueError("ECC scheme truncated")
        scheme_alg = int.from_bytes(buf[o : o + 2], "big")
        o += 2
        if scheme_alg != _TPM_ALG_NULL:
            if o + 2 > len(buf):
                raise ValueError("ECC scheme details truncated")
            o += 2
        if o + 2 > len(buf):
            raise ValueError("ECC curveID truncated")
        curve_id = int.from_bytes(buf[o : o + 2], "big")
        o += 2
        if o + 2 > len(buf):
            raise ValueError("ECC kdf truncated")
        kdf_alg = int.from_bytes(buf[o : o + 2], "big")
        o += 2
        if kdf_alg != _TPM_ALG_NULL:
            if o + 2 > len(buf):
                raise ValueError("ECC kdf details truncated")
            o += 2
        parameters = {"curveID": curve_id}
        x, o = _read_tpm2b(buf, o)
        y, o = _read_tpm2b(buf, o)
        unique = {"x": x, "y": y}
    else:
        raise ValueError(f"Unsupported TPM pubArea type: 0x{type_:04x}")

    return {
        "type": type_,
        "nameAlg": name_alg,
        "objectAttributes": object_attrs,
        "authPolicy": auth_policy,
        "parameters": parameters,
        "unique": unique,
    }


def _parse_tpm_cert_info(cert_info: bytes) -> dict:
    buf = memoryview(cert_info)
    o = 0
    if len(buf) < 6:
        raise ValueError("certInfo too short for magic+type")
    magic = int.from_bytes(buf[o : o + 4], "big")
    o += 4
    type_ = int.from_bytes(buf[o : o + 2], "big")
    o += 2
    qualified_signer, o = _read_tpm2b(buf, o)
    extra_data, o = _read_tpm2b(buf, o)
    if o + 8 + 4 + 4 + 1 > len(buf):
        raise ValueError("certInfo truncated at clockInfo")
    o += 8 + 4 + 4 + 1
    if o + 8 > len(buf):
        raise ValueError("certInfo truncated at firmwareVersion")
    o += 8
    attested_name, o = _read_tpm2b(buf, o)
    return {
        "magic": magic,
        "type": type_,
        "qualifiedSigner": qualified_signer,
        "extraData": extra_data,
        "attestedName": attested_name,
    }


def _extract_credential_public_key(auth_data: bytes) -> dict:
    import cbor2

    if len(auth_data) < 37:
        raise ValueError("authData too short for attested credential data")
    if not (auth_data[32] & 0x40):
        raise ValueError("authData missing AT flag (no attested credential data)")
    o = 37 + 16
    if len(auth_data) < o + 2:
        raise ValueError("authData truncated before credentialIdLength")
    cred_id_len = int.from_bytes(auth_data[o : o + 2], "big")
    o += 2 + cred_id_len
    if len(auth_data) <= o:
        raise ValueError("authData truncated before credentialPublicKey")
    cose_bytes = auth_data[o:]
    cose_key = cbor2.loads(cose_bytes)
    if not isinstance(cose_key, dict):
        raise ValueError("credentialPublicKey is not a CBOR map")
    return cose_key


def _assert_pub_area_matches_cose(pub_area: dict, cose_key: dict) -> None:
    type_ = pub_area["type"]
    if type_ == _TPM_ALG_RSA:
        if cose_key.get(1) != 3:
            raise ValueError("COSE key is not RSA (kty != 3) but pubArea is RSA")
        cose_n = cose_key.get(-1)
        cose_e = cose_key.get(-2)
        if not isinstance(cose_n, bytes) or not isinstance(cose_e, bytes):
            raise ValueError("RSA COSE key missing modulus/exponent")
        tpm_n = pub_area["unique"]["modulus"].lstrip(b"\x00")
        if cose_n.lstrip(b"\x00") != tpm_n:
            raise ValueError("RSA modulus mismatch between pubArea and COSE")
        cose_e_int = int.from_bytes(cose_e, "big")
        if cose_e_int != pub_area["parameters"]["exponent"]:
            raise ValueError("RSA exponent mismatch between pubArea and COSE")
        return
    if type_ == _TPM_ALG_ECC:
        if cose_key.get(1) != 2:
            raise ValueError("COSE key is not EC2 (kty != 2) but pubArea is ECC")
        cose_x = cose_key.get(-2)
        cose_y = cose_key.get(-3)
        cose_crv = cose_key.get(-1)
        if not isinstance(cose_x, bytes) or not isinstance(cose_y, bytes):
            raise ValueError("EC COSE key missing x/y")
        cose_to_tpm = {
            1: _TPM_ECC_NIST_P256,
            2: _TPM_ECC_NIST_P384,
            3: _TPM_ECC_NIST_P521,
        }
        expected_tpm_curve = cose_to_tpm.get(
            int(cose_crv) if cose_crv is not None else -1
        )
        if expected_tpm_curve != pub_area["parameters"]["curveID"]:
            raise ValueError(
                f"EC curve mismatch: COSE crv={cose_crv}, "
                f"TPM curveID=0x{pub_area['parameters']['curveID']:04x}"
            )
        if cose_x != pub_area["unique"]["x"] or cose_y != pub_area["unique"]["y"]:
            raise ValueError("EC point coordinates mismatch between pubArea and COSE")
        return
    raise ValueError(f"Unhandled pubArea.type 0x{type_:04x}")


def _verify_cose_signature(
    public_key: Any,
    signature: bytes,
    signed_data: bytes,
    alg: int,
) -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

    if alg == _COSE_EDDSA:
        if not isinstance(public_key, ed25519.Ed25519PublicKey):
            raise ValueError(
                "EdDSA (alg=-8) requires an Ed25519 public key, "
                f"got {type(public_key).__name__}"
            )
        public_key.verify(signature, signed_data)
        return

    if alg == _COSE_ES256:
        hash_algo: hashes.HashAlgorithm = hashes.SHA256()
    elif alg == _COSE_ES384:
        hash_algo = hashes.SHA384()
    elif alg == _COSE_ES512:
        hash_algo = hashes.SHA512()
    elif alg == _COSE_RS256:
        hash_algo = hashes.SHA256()
    elif alg == _COSE_RS1:
        hash_algo = hashes.SHA1()
    else:
        raise ValueError(f"Unsupported COSE algorithm: {alg}")

    if isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, signed_data, ec.ECDSA(hash_algo))
    elif isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(signature, signed_data, padding.PKCS1v15(), hash_algo)
    else:
        raise ValueError(f"Unsupported public key type: {type(public_key).__name__}")


async def _verify_cose_signature_async(
    public_key: Any,
    signature: bytes,
    signed_data: bytes,
    alg: int,
) -> None:
    await asyncio.to_thread(
        _verify_cose_signature, public_key, signature, signed_data, alg
    )


def _aaguid_pinning_active() -> bool:
    security = get_config().security
    return bool(
        security.WEBAUTHN_ENFORCE_AAGUID_VALIDATION
        and security.WEBAUTHN_AAGUID_WHITELIST_SET
    )


def _anonymous_rate_identifier() -> str:
    from ...infrastructure.middleware.correlation import client_ip_var

    ip = client_ip_var.get()
    return f"anonymous:{ip}" if ip else "anonymous"


_DECOY_CREDENTIAL_PURPOSE = b"gadnet:webauthn:decoy-credential:v1"


def _decoy_credential_descriptor(username: str) -> dict[str, Any]:
    import hmac

    key = get_config().security.ENCRYPTION_KEY
    key_bytes = key if isinstance(key, bytes) else str(key).encode("utf-8")
    digest = hmac.new(
        key_bytes,
        _DECOY_CREDENTIAL_PURPOSE + b"\x00" + username.lower().encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return {
        "id": base64.urlsafe_b64encode(digest).decode().rstrip("="),
        "type": "public-key",
        "transports": list(_ALL_TRANSPORTS),
    }


_KNOWN_TRANSPORTS = frozenset({"usb", "nfc", "ble", "smart-card", "hybrid", "internal"})
_ALL_TRANSPORTS = ("usb", "nfc", "ble", "internal", "hybrid")


def _sanitize_transports(value: Any) -> list[str] | None:
    if not isinstance(value, list):
        return None
    seen = [t for t in value if isinstance(t, str) and t in _KNOWN_TRANSPORTS]
    return sorted(set(seen)) or None


def _b64url_canonical(value: str) -> str:
    return value.replace("+", "-").replace("/", "_").rstrip("=")


def _validate_tpm_attestation_data(
    pub_area: bytes,
    cert_info: bytes,
    alg: int,
    auth_data: bytes,
    client_data_hash: bytes,
) -> "ValidationResult | None":
    try:
        pub_area_parsed = _parse_tpm_pub_area(pub_area)
    except ValueError as parse_err:
        return create_webauthn_validation_result(
            False, f"TPM pubArea parse error: {parse_err}"
        )

    try:
        cose_key = _extract_credential_public_key(auth_data)
    except ValueError as auth_err:
        return create_webauthn_validation_result(False, str(auth_err))

    try:
        _assert_pub_area_matches_cose(pub_area_parsed, cose_key)
    except ValueError as match_err:
        _logger.critical(
            "AP-P1-009: TPM pubArea does not match credentialPublicKey "
            "— attestation could be enrolling a different key"
        )
        return create_webauthn_validation_result(
            False, f"TPM pubArea/credentialPublicKey mismatch: {match_err}"
        )

    try:
        cert_info_parsed = _parse_tpm_cert_info(cert_info)
    except ValueError as ci_err:
        return create_webauthn_validation_result(
            False, f"TPM certInfo parse error: {ci_err}"
        )

    if cert_info_parsed["magic"] != 0xFF544347:
        return create_webauthn_validation_result(
            False, "TPM certInfo: bad magic (not TPM_GENERATED_VALUE)"
        )
    if cert_info_parsed["type"] != 0x8017:
        return create_webauthn_validation_result(
            False, "TPM certInfo: type != TPM_ST_ATTEST_CERTIFY"
        )

    try:
        hash_ctor = _cose_alg_to_hashlib(alg)
    except ValueError as hash_err:
        return create_webauthn_validation_result(False, f"TPM attestation: {hash_err}")
    expected_extra = hash_ctor(auth_data + client_data_hash).digest()
    if cert_info_parsed["extraData"] != expected_extra:
        _logger.critical(
            "AP-P1-009: TPM certInfo.extraData mismatch — signature "
            "would not be over our authData||clientDataHash"
        )
        return create_webauthn_validation_result(
            False, "TPM certInfo.extraData != hash(authData||clientDataHash)"
        )

    try:
        name_hash_ctor = _tpm_alg_to_hashlib(pub_area_parsed["nameAlg"])
    except ValueError as name_err:
        return create_webauthn_validation_result(
            False, f"TPM pubArea.nameAlg unsupported: {name_err}"
        )
    expected_name = (
        pub_area_parsed["nameAlg"].to_bytes(2, "big")
        + name_hash_ctor(pub_area).digest()
    )
    if cert_info_parsed["attestedName"] != expected_name:
        _logger.critical(
            "AP-P1-009: TPM certInfo.attested.name does not match "
            "nameAlg||hash(pubArea)"
        )
        return create_webauthn_validation_result(
            False, "TPM certInfo.attested.name mismatch"
        )
    return None


def _validate_tpm_aik_certificate(aik_cert: "Certificate") -> "ValidationResult | None":
    from cryptography import x509

    if aik_cert.version != x509.Version.v3:
        return create_webauthn_validation_result(
            False, "TPM AIK cert: must be X.509 v3"
        )
    if len(aik_cert.subject):
        return create_webauthn_validation_result(
            False, "TPM AIK cert: Subject must be empty"
        )
    try:
        bc = aik_cert.extensions.get_extension_for_oid(
            x509.ExtensionOID.BASIC_CONSTRAINTS
        ).value
        if getattr(bc, "ca", False):
            return create_webauthn_validation_result(
                False, "TPM AIK cert: Basic Constraints cA must be False"
            )
    except x509.ExtensionNotFound as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )
    try:
        eku_ext = aik_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        aik_oid = x509.ObjectIdentifier("2.23.133.8.3")
        if aik_oid not in eku_ext.value:
            return create_webauthn_validation_result(
                False,
                "TPM AIK cert: EKU missing tcg-kp-AIKCertificate " "(2.23.133.8.3)",
            )
    except x509.ExtensionNotFound:
        return create_webauthn_validation_result(
            False, "TPM AIK cert: EKU extension is required"
        )
    return None


class WebAuthnManager:

    def __init__(self):
        self._security_manager = None

        config = get_config()
        self.rp_id = config.pwa.RP_ID
        self.rp_name = config.pwa.RP_NAME

        self._rate_limits = {
            "registration": {"max_attempts": 5, "window_minutes": 15},
            "authentication": {"max_attempts": 10, "window_minutes": 5},
            "recovery": {"max_attempts": 3, "window_minutes": 30},
        }

    @property
    def security_manager(self):
        if self._security_manager is None:
            from ...security.manager import security_manager

            self._security_manager = security_manager
        return self._security_manager

    async def _check_rate_limit(self, user_identifier: str, operation: str) -> bool:
        try:
            from ...infrastructure.middleware.rate_limiting.enhanced import (
                get_enhanced_auth_rate_limiter,
            )

            rate_limiter = get_enhanced_auth_rate_limiter()

            auth_type = (
                "webauthn"
                if operation in ["registration", "authentication"]
                else "login"
            )

            allowed, details = await rate_limiter.check_auth_rate_limit(
                identifier=user_identifier,
                auth_type=auth_type,
                request_metadata={"operation": operation},
            )

            if not allowed:
                reason = details.get("reason", "rate_limit_exceeded")
                retry_after = details.get("retry_after", 60)

                await audit_logger.log_security_event(
                    event_type="webauthn_rate_limit_exceeded",
                    username=user_identifier,
                    details={
                        "operation": operation,
                        "reason": reason,
                        "retry_after_seconds": retry_after,
                        "threat_level": details.get("threat_level", "normal"),
                    },
                    severity="medium",
                )

                _logger.warning(
                    f"Rate limit exceeded for {operation}: {user_identifier}, reason: {reason}"
                )
                raise WebAuthnError(
                    "Too many authentication attempts. Please try again later."
                )

            return True

        except WebAuthnError:
            raise
        except Exception as e:
            _logger.critical(
                f"Rate limit check FAILED for {user_identifier} - BLOCKING for security: {e}"
            )
            raise WebAuthnError(
                "Rate limiting system error - access denied for security"
            )

    async def generate_registration_options(
        self,
        user: User,
        allow_platform: bool = False,
        require_discoverable: bool = False,
    ) -> dict[str, Any]:
        try:
            username = user.username
            await self._check_rate_limit(username, "registration")
            existing_creds = await self._get_user_credentials(username)
            is_admin = user.is_admin()
            first_admin_credential = is_admin and not existing_creds
            if first_admin_credential:
                stored_user = await db.get_user_safe(username)
                first_admin_credential = not (
                    stored_user and stored_user.get("auth_method") == "certificate"
                )

            attestation_pref = "direct" if _aaguid_pinning_active() else "none"
            selection, hints = self._registration_authenticator_selection(
                is_admin=is_admin,
                first_admin_credential=first_admin_credential,
                allow_platform=allow_platform,
                require_discoverable=require_discoverable,
            )
            challenge = (
                base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
            )
            timeout = get_config().security.webauthn_registration_timeout_effective
            options = {
                "challenge": challenge,
                "rp": {"id": self.rp_id, "name": self.rp_name},
                "user": {
                    "id": base64.urlsafe_b64encode(
                        hashlib.sha256(user.uuid.encode()).digest()
                    )
                    .decode()
                    .rstrip("="),
                    "name": username,
                    "displayName": user.full_name,
                },
                "pubKeyCredParams": [
                    {"alg": alg, "type": "public-key"}
                    for alg in (
                        _COSE_ES256,
                        _COSE_ES384,
                        _COSE_ES512,
                        _COSE_EDDSA,
                        _COSE_RS256,
                    )
                ],
                "authenticatorSelection": selection,
                "hints": hints,
                "excludeCredentials": [
                    {
                        "id": cred.credential_id,
                        "type": "public-key",
                        "transports": cred.transports or list(_ALL_TRANSPORTS),
                    }
                    for cred in existing_creds
                ],
                "attestation": attestation_pref,
                "timeout": timeout * 1000,
            }
            await self._store_registration_challenge(
                username, challenge, attestation_pref, timeout
            )
            _logger.info(
                "Generated WebAuthn registration options for %s (attestation=%s)",
                username,
                attestation_pref,
            )
            return options
        except Exception as error:
            _logger.error(f"Error generating WebAuthn registration options: {error}")
            raise WebAuthnError("Failed to generate registration options") from error

    @staticmethod
    def _registration_authenticator_selection(
        *,
        is_admin: bool,
        first_admin_credential: bool,
        allow_platform: bool,
        require_discoverable: bool,
    ) -> tuple[dict[str, Any], list[str]]:
        resident_required = first_admin_credential or (
            not is_admin and require_discoverable
        )
        selection: dict[str, Any] = {
            "userVerification": "required",
            "residentKey": "required" if resident_required else "preferred",
            "requireResidentKey": resident_required,
        }
        if not is_admin:
            selection["authenticatorAttachment"] = None
        elif first_admin_credential and not allow_platform:
            selection["authenticatorAttachment"] = "cross-platform"
            return selection, ["hybrid", "security-key"]
        return selection, []

    async def _store_registration_challenge(
        self, username: str, challenge: str, attestation_pref: str, timeout: int
    ) -> None:
        saved = await db.set(
            f"webauthn_challenge:{username}:{challenge}",
            {
                "created_at": datetime.now(UTC).isoformat(),
                "type": "registration",
                "attestation_pref": attestation_pref,
            },
            expire=timeout,
        )
        if saved is not True:
            raise WebAuthnError("Registration challenge could not be stored")

    async def verify_registration(
        self,
        user: User,
        response: WebAuthnRegistrationResponse,
        credential_name: str = "Biometric Authenticator",
        authenticator_attachment: str | None = None,
        device_name: str = "Biometric Authenticator",
        device_type: str = "platform",
        device_mac: str | None = None,
    ) -> WebAuthnCredential:
        credential = await self.verify_registration_no_persist(
            user,
            response,
            credential_name=credential_name,
            authenticator_attachment=authenticator_attachment,
            device_name=device_name,
            device_type=device_type,
        )
        if device_mac:
            credential.device_mac = device_mac
        await self.persist_credential(user, credential)
        return credential

    async def verify_registration_no_persist(
        self,
        user: User,
        response: WebAuthnRegistrationResponse,
        credential_name: str = "Biometric Authenticator",
        authenticator_attachment: str | None = None,
        device_name: str = "Biometric Authenticator",
        device_type: str = "platform",
        *,
        expected_challenge: str | None = None,
    ) -> WebAuthnCredential:
        try:
            if not self._validate_registration_request(user, response):
                raise WebAuthnError("Invalid registration request parameters")

            username = user.username
            raw_client_data, client_data, challenge = (
                await self._registration_client_data(
                    username, response.response.get("clientDataJSON")
                )
            )
            if expected_challenge is not None and challenge != expected_challenge:
                await self._log_failed_registration(username, "challenge_mismatch")
                raise WebAuthnError(
                    "Registration challenge mismatch",
                    details={
                        "client_fault": True,
                        "reason": "Registration challenge does not match this setup session",
                    },
                )
            attestation_pref = await self._consume_registration_challenge(
                username, challenge
            )
            attestation_object, auth_data = await self._verify_registration_attestation(
                username, response, raw_client_data, client_data, attestation_pref
            )
            credential_id = cast("str", response.raw_id)
            await self._verify_registration_credential_id(
                username, credential_id, response.id, auth_data
            )
            public_key_der, algorithm = await self._registration_public_key(
                username, attestation_object
            )
            is_first = await self._check_registration_credential_capacity(username)

            flags = auth_data[32]
            return WebAuthnCredential(
                credential_id=credential_id,
                public_key=public_key_der,
                algorithm=algorithm,
                algorithm_hash=hashlib.sha256(str(algorithm).encode()).hexdigest(),
                public_key_hash=hashlib.sha256(
                    base64.b64decode(public_key_der)
                ).hexdigest(),
                user_id=username,
                name=credential_name,
                sign_count=int.from_bytes(auth_data[33:37], "big"),
                authenticator_attachment=authenticator_attachment,
                device_name=device_name,
                device_type=device_type,
                is_primary=is_first,
                backup_eligible=bool(flags & 0x08),
                backup_state=bool(flags & 0x10),
                transports=_sanitize_transports(
                    response.transports or response.response.get("transports")
                ),
            )
        except WebAuthnError:
            raise
        except Exception as e:
            _logger.error(f"WebAuthn registration verification failed: {e}")
            raise WebAuthnError("Registration verification failed")

    async def _registration_client_data(
        self, username: str, encoded: object
    ) -> tuple[bytes, dict[str, Any], str]:
        try:
            raw, client_data = self._parse_webauthn_client_data(encoded)
            challenge = client_data.get("challenge")
            if not isinstance(challenge, str) or not challenge:
                raise ValueError("Expected a non-empty challenge string")
            return raw, client_data, challenge
        except ValueError as error:
            _logger.error(
                f"Registration challenge extraction failed for {username}: {error}"
            )
            await self._log_failed_registration(username, "challenge_extraction_failed")
            raise WebAuthnError("Invalid client data") from error

    async def _consume_registration_challenge(
        self, username: str, challenge: str
    ) -> str:
        challenge_key = f"webauthn_challenge:{username}:{challenge}"
        challenge_data = await db.get(challenge_key)
        if (
            not isinstance(challenge_data, dict)
            or challenge_data.get("type") != "registration"
        ):
            _logger.error(f"Registration challenge verification failed for {username}")
            await self._log_failed_registration(
                username, "challenge_verification_failed"
            )
            raise WebAuthnError("WebAuthn registration verification failed")

        security_cfg = get_config().security
        await self._mark_challenge_as_used(
            challenge,
            ttl=max(
                security_cfg.WEBAUTHN_CHALLENGE_TIMEOUT,
                security_cfg.webauthn_registration_timeout_effective,
            ),
        )
        await db.delete(challenge_key)
        return challenge_data.get("attestation_pref", "none")

    async def _verify_registration_attestation(
        self,
        username: str,
        response: WebAuthnRegistrationResponse,
        raw_client_data: bytes,
        client_data: dict[str, Any],
        attestation_pref: str,
    ) -> tuple[str, bytes]:
        validation = await self._validate_registration_response(response)
        if not validation.is_valid:
            _logger.error(
                f"Registration response validation failed for {username}: {validation.error}"
            )
            await self._log_failed_registration(
                username, f"response_validation_failed: {validation.error}"
            )
            raise WebAuthnError("Invalid registration response format")

        validation = await self._validate_client_data_fields(
            client_data, "webauthn.create"
        )
        if not validation.is_valid:
            _logger.error(
                f"Registration client data invalid for {username}: {validation.error}"
            )
            await self._log_failed_registration(
                username, f"client_data_invalid: {validation.error}"
            )
            raise WebAuthnError("Invalid client data")

        attestation_object = response.response.get("attestationObject")
        if not attestation_object:
            raise WebAuthnError("Missing clientDataJSON or attestationObject")
        validation = await self._validate_attestation_object(
            attestation_object,
            hashlib.sha256(raw_client_data).digest(),
            expected_attestation_pref=attestation_pref,
        )
        if not validation.is_valid:
            _logger.error(
                f"Registration attestation invalid for {username}: {validation.error}"
            )
            await self._log_failed_registration(
                username, f"attestation_invalid: {validation.error}"
            )
            raise WebAuthnError(
                "Invalid attestation object",
                details={"reason": validation.error, "client_fault": True},
            )
        return attestation_object, validation.data["auth_data"]

    async def _verify_registration_credential_id(
        self, username: str, raw_id: str, credential_id: str, auth_data: bytes
    ) -> None:
        attested_id = self._attested_credential_id(auth_data)
        if attested_id is not None and (
            _b64url_canonical(raw_id)
            == _b64url_canonical(credential_id)
            == base64.urlsafe_b64encode(attested_id).decode().rstrip("=")
        ):
            return
        _logger.error(
            f"Registration credential id mismatch for {username}: "
            "rawId/id do not match the attested credentialId"
        )
        await self._log_failed_registration(username, "credential_id_mismatch")
        raise WebAuthnError(
            "Invalid registration response format",
            details={"reason": "credential_id_mismatch", "client_fault": True},
        )

    async def _registration_public_key(
        self, username: str, attestation_object: str
    ) -> tuple[str, int]:
        try:
            validation = await self._extract_and_validate_public_key(attestation_object)
            if not validation.is_valid:
                _logger.error(
                    f"Registration public key invalid for {username}: {validation.error}"
                )
                await self._log_failed_registration(
                    username, f"public_key_invalid: {validation.error}"
                )
                raise WebAuthnError(
                    "Invalid public key",
                    details={"reason": validation.error, "client_fault": True},
                )

            public_key_der = validation.data.get("public_key")
            algorithm = validation.data.get("algorithm")
            if not public_key_der or algorithm is None:
                _logger.error(f"Registration public key data missing for {username}")
                await self._log_failed_registration(username, "public_key_data_missing")
                raise WebAuthnError("Public key data incomplete")
            return public_key_der, algorithm
        except WebAuthnError:
            raise
        except Exception as error:
            _logger.error(f"Public key extraction failed: {error}")
            await self._log_failed_registration(
                username, "public_key_extraction_failed"
            )
            raise WebAuthnError("Public key extraction failed") from error

    async def _check_registration_credential_capacity(self, username: str) -> bool:
        existing = await self._get_user_credentials(username)
        security_cfg = get_config().security
        max_age = security_cfg.WEBAUTHN_MAX_CREDENTIAL_AGE
        live_count = sum(
            cred.is_active and not self._is_credential_age_expired(cred, max_age)
            for cred in existing
        )
        limit = security_cfg.WEBAUTHN_MAX_RESIDENT_KEYS
        if live_count >= limit:
            await self._log_failed_registration(username, "credential_limit_exceeded")
            _logger.warning(
                f"User {username} exceeded credential limit: {live_count}/{limit}"
            )
            raise WebAuthnError(
                "Maximum number of security credentials reached. Please remove an existing credential first."
            )
        return live_count == 0

    @staticmethod
    def _credential_age_seconds(credential: WebAuthnCredential) -> float:
        created = credential.created_at
        if created.tzinfo is None:
            created = created.replace(tzinfo=UTC)
        return (datetime.now(UTC) - created).total_seconds()

    @classmethod
    def _is_credential_age_expired(
        cls, credential: WebAuthnCredential, max_age: int
    ) -> bool:
        return max_age > 0 and cls._credential_age_seconds(credential) > max_age

    async def persist_credential(
        self, user: User, credential: WebAuthnCredential
    ) -> None:
        try:
            async with account_lock(user.username):
                await self._publish_credential(user, credential)
        except WebAuthnError:
            raise
        except Exception as error:
            _logger.error(
                "WebAuthn credential persistence failed (%s)", type(error).__name__
            )
            raise WebAuthnError("Credential persistence failed") from error

        _logger.info("WebAuthn credential registered for user: %s", user.username)
        if user.is_admin():
            try:
                from ...network import setup_ap_manager

                await setup_ap_manager.mark_admin_configured(
                    user.username, defer_zones=True
                )
            except Exception as error:
                _logger.warning(
                    "Failed to mark admin as configured (%s)", type(error).__name__
                )

    async def _publish_credential(
        self, user: User, credential: WebAuthnCredential
    ) -> None:
        user_creds = await self._get_user_credentials(user.username)
        kept, retired = self._plan_credential_rotation(user_creds, credential)
        if "uuid" in user.model_fields_set:
            credential.account_uuid = user.uuid
        key = f"webauthn_credential:{credential.credential_id}"
        record = credential.to_dict()
        async with webauthn_storage_lock(key):
            claimed = await db.set_nx(key, record)
        if not claimed:
            await self._log_failed_registration(
                user.username, "credential_id_collision"
            )
            raise WebAuthnError("Credential ID already exists or could not be stored")

        try:
            await self._save_user_credentials(
                user.username,
                [*kept, credential],
                expected_uuid=credential.account_uuid,
            )
        except Exception:
            await self._withdraw_unlisted_credential(key, record)
            raise

        for retired_id in retired:
            try:
                if not await self._delete_credential_record(
                    user, retired_id, listed=True
                ):
                    raise RuntimeError("Credential removal was not confirmed")
            except Exception as error:
                _logger.warning(
                    "Could not remove superseded passkey (%s)", type(error).__name__
                )
        if user_creds:
            await self._log_credential_rotation(user, user_creds, credential)

    @classmethod
    def _plan_credential_rotation(
        cls, current: list[WebAuthnCredential], replacement: WebAuthnCredential
    ) -> tuple[list[WebAuthnCredential], list[str]]:
        max_age = get_config().security.WEBAUTHN_MAX_CREDENTIAL_AGE
        kept: list[WebAuthnCredential] = []
        retired: list[str] = []
        for credential in current:
            if credential.credential_id == replacement.credential_id:
                continue
            same_authenticator = (
                credential.aaguid is not None
                and credential.aaguid == replacement.aaguid
                and credential.name == replacement.name
            )
            if same_authenticator or cls._is_credential_age_expired(
                credential, max_age
            ):
                retired.append(credential.credential_id)
            else:
                kept.append(credential)
        return kept, retired

    @staticmethod
    async def _delete_credential_record(
        user: User, credential_id: str, *, listed: bool
    ) -> bool:
        key = f"webauthn_credential:{credential_id}"
        async with webauthn_storage_lock(key):
            record = await db.get(key)
            if record is None:
                if not listed:
                    return False
                if db.file_backend is None:
                    return await db.redis_backend.absence_confirmed(key) is True
                return await db.confirm_durable_value(key, None) is True
            if isinstance(record, str):
                record = json.loads(CryptoUtils.decrypt_data(record))
            if (
                not isinstance(record, dict)
                or record.get("credential_id") != credential_id
                or record.get("user_id") != user.username
                or (
                    record.get("account_uuid") is not None
                    and record["account_uuid"] != user.uuid
                )
            ):
                return False

            return await db.delete_confirmed(key, file_first=True) is True

    @staticmethod
    async def _withdraw_unlisted_credential(key: str, record: dict[str, Any]) -> None:
        try:
            async with webauthn_storage_lock(key):
                if await db.delete_matching_durable(key, record):
                    return
            raise RuntimeError("Credential removal was not confirmed")
        except Exception as error:
            _logger.error("Unlisted passkey cleanup failed (%s)", type(error).__name__)

    @staticmethod
    async def _log_credential_rotation(
        user: User, previous: list[WebAuthnCredential], new: WebAuthnCredential
    ) -> None:
        rotated_at = datetime.now(UTC).isoformat()
        try:
            await audit_logger.log_security_event(
                event_type="webauthn_identity_rotated",
                username=user.username,
                severity="medium",
                details={
                    "old_credential_id": previous[0].credential_id[:16],
                    "new_credential_id": new.credential_id[:16],
                    "rotated_at": rotated_at,
                    "prior_credential_count": len(previous),
                },
            )
            await db.set(
                f"webauthn_rotation:{new.account_uuid or user.username}",
                rotated_at,
                expire=90 * 24 * 60 * 60,
            )
        except Exception as error:
            _logger.warning(
                "Could not record passkey rotation (%s)", type(error).__name__
            )

    async def _store_authentication_challenge(
        self, challenge: str, username: str | None, ceremony_binding: str | None
    ) -> None:
        keys = [f"webauthn_challenge:{username or 'anonymous'}:{challenge}"]
        if username and username != "anonymous":
            keys.append(f"webauthn_challenge:anonymous:{challenge}")
        data = {
            "created_at": datetime.now(UTC).isoformat(),
            "type": "authentication",
            "username": username,
        }
        if ceremony_binding:
            data["binding"] = hash_ceremony_binding(ceremony_binding)
        timeout = get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT
        try:
            for key in keys:
                if not await db.set(key, data, expire=timeout):
                    raise WebAuthnError("Authentication challenge could not be stored")
        except (Exception, asyncio.CancelledError):
            for key in keys:
                try:
                    await db.delete(key)
                except Exception as error:
                    _logger.warning(
                        "Partial authentication challenge cleanup failed (%s)",
                        type(error).__name__,
                    )
            raise

    async def generate_authentication_options(
        self,
        username: str | None = None,
        *,
        ceremony_binding: str | None = None,
    ) -> dict[str, Any]:
        try:
            identifier = username or _anonymous_rate_identifier()
            await self._check_rate_limit(identifier, "authentication")

            challenge_bytes = secrets.token_bytes(32)
            challenge = base64.urlsafe_b64encode(challenge_bytes).decode().rstrip("=")

            allow_credentials = []
            if username:
                user_creds = await self._get_user_credentials(username)
                allow_credentials = [
                    {
                        "id": cred.credential_id,
                        "type": "public-key",
                        "transports": list(_ALL_TRANSPORTS),
                    }
                    for cred in user_creds
                    if cred.is_active
                ]
                if not allow_credentials:
                    allow_credentials = [_decoy_credential_descriptor(username)]

            hints = ["client-device", "hybrid"] if username else ["client-device"]

            authentication_options = {
                "challenge": challenge,
                "rpId": self.rp_id,
                "allowCredentials": allow_credentials,
                "userVerification": "required",
                "hints": hints,
                "timeout": (
                    get_config().security.WEBAUTHN_AUTH_TIMEOUT
                    or get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT
                )
                * 1000,
            }

            await self._store_authentication_challenge(
                challenge, username, ceremony_binding
            )

            _logger.info(
                f"Generated WebAuthn authentication options for user: {username}"
            )
            return authentication_options

        except Exception as e:
            _logger.error(
                "Error generating WebAuthn authentication options (%s)",
                type(e).__name__,
            )
            raise WebAuthnError("Failed to generate authentication options")

    def _decode_authentication_client_data(
        self, response: WebAuthnAuthenticationResponse, username: str | None
    ) -> tuple[bytes, dict[str, Any]]:
        encoded = response.response.get("clientDataJSON")
        if not encoded:
            _logger.critical(f"SECURITY: Missing clientDataJSON for user {username}")
            raise WebAuthnError("Missing clientDataJSON")
        try:
            return self._parse_webauthn_client_data(encoded)
        except ValueError as error:
            _logger.critical(
                "SECURITY: Invalid clientDataJSON for user %s: %s", username, error
            )
            raise WebAuthnError("Invalid clientDataJSON") from error

    async def _validate_authentication_origin(
        self, client_data: dict[str, Any], username: str | None
    ) -> None:
        ceremony_type = client_data.get("type")
        if ceremony_type != "webauthn.get":
            _logger.critical(
                f"SECURITY: Invalid ceremony type '{ceremony_type}' for user {username}"
            )
            raise WebAuthnError("Invalid ceremony type - expected webauthn.get")

        origin = client_data.get("origin")
        if not isinstance(origin, str) or not origin:
            _logger.critical(f"SECURITY: Missing origin for user {username}")
            raise WebAuthnError("Missing origin")

        if not await self._validate_origin(origin):
            _logger.critical(
                f"SECURITY: Origin validation failed '{origin}' for user {username}"
            )
            raise WebAuthnError("Origin validation failed")

        top_origin = client_data.get("topOrigin")
        if top_origin or client_data.get("crossOrigin") is True:
            allow_cross_origin = getattr(
                get_config().security, "WEBAUTHN_ALLOW_CROSS_ORIGIN_IFRAME", False
            )
            if not allow_cross_origin:
                _logger.critical(
                    f"SECURITY: Cross-origin iframe WebAuthn attempt blocked for user {username}. "
                    f"origin={origin}, topOrigin={top_origin}"
                )
                raise WebAuthnError("Cross-origin iframe WebAuthn is not allowed")

            if top_origin and not await self._validate_origin(top_origin):
                _logger.critical(
                    f"SECURITY: Top origin validation failed '{top_origin}' for user {username}"
                )
                raise WebAuthnError("Top origin validation failed")

            _logger.warning(
                f"WebAuthn from cross-origin iframe: origin={origin}, topOrigin={top_origin}, user={username}"
            )

    async def _verify_authentication_binding(
        self,
        challenge_data: dict[str, Any],
        challenge_from_client: str,
        ceremony_binding: str | None,
        username: str | None,
    ) -> None:
        stored_binding = challenge_data.get("binding")
        if stored_binding:
            presented = (
                hash_ceremony_binding(ceremony_binding) if ceremony_binding else ""
            )
            if not presented or not secrets.compare_digest(presented, stored_binding):
                _logger.critical(
                    f"SECURITY: Ceremony binding mismatch for user {username} "
                    f"(cookie {'missing' if not ceremony_binding else 'foreign'}) "
                    f"— assertion presented outside the originating browser"
                )
                try:
                    await audit_logger.log_security_event(
                        event_type="webauthn_ceremony_binding_mismatch",
                        username=username or "unknown",
                        details={
                            "cookie_present": bool(ceremony_binding),
                            "challenge_prefix": challenge_from_client[:16],
                        },
                        severity="critical",
                    )
                except Exception as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )
                raise WebAuthnError("Challenge verification failed")

    async def _verify_authentication_challenge_age(
        self, challenge_key: str, challenge_data: dict[str, Any], username: str | None
    ) -> None:
        try:
            challenge_created_str = challenge_data.get("created_at")
            if challenge_created_str:
                challenge_created = datetime.fromisoformat(challenge_created_str)
                challenge_age = (datetime.now(UTC) - challenge_created).total_seconds()

                if challenge_age > get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT:
                    _logger.critical(
                        f"SECURITY: Challenge timeout exceeded for user {username}: "
                        f"{challenge_age:.1f}s > {get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT}s "
                        f"(challenge should have been cleaned by Redis TTL - possible clock skew)"
                    )
                    await db.delete(challenge_key)
                    raise WebAuthnError("Challenge has expired")

                _logger.debug(
                    f"Challenge age verification passed: {challenge_age:.1f}s < {get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT}s"
                )
        except (ValueError, KeyError, TypeError) as e:
            _logger.warning(
                f"Challenge timestamp validation error for user {username}: {e}"
            )

    async def _consume_authentication_challenge(
        self,
        client_data: dict[str, Any],
        username: str | None,
        ceremony_binding: str | None,
        require_ceremony_binding: bool = False,
    ) -> str | None:
        challenge_from_client = client_data.get("challenge")
        if not isinstance(challenge_from_client, str) or not challenge_from_client:
            _logger.critical(f"SECURITY: Missing challenge for user {username}")
            raise WebAuthnError("Missing challenge")

        challenge_key = (
            f"webauthn_challenge:{username or 'anonymous'}:{challenge_from_client}"
        )
        challenge_data = await db.get(challenge_key)

        if not isinstance(challenge_data, dict) or not challenge_data:
            dummy_key = f"webauthn_challenge:dummy:{secrets.token_hex(22)[:43]}"
            _ = await db.get(dummy_key)

            _logger.critical(
                f"SECURITY: Challenge not found or expired for user {username}"
            )
            raise WebAuthnError("Challenge verification failed")

        if not username:
            username = challenge_data.get("username")

        if require_ceremony_binding and not challenge_data.get("binding"):
            raise WebAuthnError("Challenge is not bound to a browser ceremony")

        if challenge_data.get("type") != "authentication":
            _logger.critical(f"SECURITY: Invalid challenge type for user {username}")
            raise WebAuthnError("Invalid challenge type")
        await self._verify_authentication_binding(
            challenge_data, challenge_from_client, ceremony_binding, username
        )
        await self._verify_authentication_challenge_age(
            challenge_key, challenge_data, username
        )
        await self._mark_challenge_as_used(challenge_from_client)

        await db.delete(challenge_key)
        stored_username = challenge_data.get("username")
        if stored_username:
            other_key = f"webauthn_challenge:{stored_username}:{challenge_from_client}"
            if other_key != challenge_key:
                await db.delete(other_key)
        _logger.debug(f"Challenge verified and deleted for user {username}")
        return username

    async def _check_authentication_user(
        self, assertion_response: dict[str, Any], username: str | None
    ) -> str | None:
        if username:
            user_data = await db.get_user_safe(username)
            if not user_data:
                _logger.warning(
                    f"SECURITY: User not found during authentication: {username}"
                )
                raise WebAuthnError("Authentication failed")

            temp_user = User(**user_data)
            if not temp_user.is_active:
                _logger.warning(
                    f"SECURITY: Early check - Blocked authentication for disabled user {username}"
                )
                raise WebAuthnError("User account is disabled")

            _logger.debug(f"Early user active check passed for {username}")

        user_handle_b64 = assertion_response.get("userHandle")
        if user_handle_b64 and username:
            await self._verify_user_handle(user_handle_b64, username, user_data)
        return user_handle_b64

    def _verify_authentication_credential_integrity(
        self, credential_dict: dict[str, Any], username: str | None
    ) -> None:
        if credential_dict.get("algorithm_hash") and credential_dict.get("algorithm"):
            expected_algo_hash = hashlib.sha256(
                str(credential_dict["algorithm"]).encode()
            ).hexdigest()
            if not secrets.compare_digest(
                credential_dict["algorithm_hash"], expected_algo_hash
            ):
                _logger.critical(
                    f"SECURITY ALERT: Algorithm integrity check failed for user {username}! "
                    f"Expected hash: {credential_dict['algorithm_hash']}, Got: {expected_algo_hash}. "
                    f"Possible database tampering or algorithm downgrade attack."
                )
                raise WebAuthnError("Credential integrity verification failed")

        if credential_dict.get("public_key_hash") and credential_dict.get("public_key"):
            current_key_hash = hashlib.sha256(
                base64.b64decode(credential_dict["public_key"])
            ).hexdigest()
            if not secrets.compare_digest(
                credential_dict["public_key_hash"], current_key_hash
            ):
                _logger.critical(
                    f"SECURITY ALERT: Public key integrity check failed for user {username}! "
                    f"Expected hash: {credential_dict['public_key_hash']}, Got: {current_key_hash}. "
                    f"Possible public key substitution attack."
                )
                raise WebAuthnError("Credential integrity verification failed")

    async def _load_authentication_credential(
        self, credential_id: str, username: str | None
    ) -> WebAuthnCredential:
        credential_data = await db.get(f"webauthn_credential:{credential_id}")
        if not credential_data:
            raise WebAuthnError("Credential not found")

        if isinstance(credential_data, dict):
            credential_dict = credential_data
        elif isinstance(credential_data, str):
            try:
                credential_dict = json.loads(CryptoUtils.decrypt_data(credential_data))
            except Exception as e:
                _logger.error(
                    f"SECURITY: Failed to decrypt WebAuthn credential for user {username}: {e}"
                )
                raise WebAuthnError(
                    "WebAuthn credential data corrupted or improperly encrypted"
                )
        else:
            raise WebAuthnError("Invalid credential data format")
        self._verify_authentication_credential_integrity(credential_dict, username)
        credential_dict = apply_backward_compatibility(credential_dict)
        credential = WebAuthnCredential(**credential_dict)

        if not credential.is_active:
            raise WebAuthnError("Credential is disabled")
        if not await self._is_credential_listed(credential):
            raise WebAuthnError("Credential is not published for this account")
        return credential

    @staticmethod
    async def _is_credential_listed(credential: WebAuthnCredential) -> bool:
        if credential.account_uuid is not None:
            keys = [f"user_webauthn_creds:{credential.account_uuid}"]
        else:
            user_data = await db.get_user_safe(credential.user_id) or {}
            keys = [
                f"user_webauthn_creds:{account}"
                for account in dict.fromkeys(
                    (user_data.get("uuid"), credential.user_id)
                )
                if account
            ]
        listed = None
        for key in keys:
            listed = await db.get(key)
            if listed is not None:
                break
        if isinstance(listed, dict):
            listed = listed.get("credentials")
        return isinstance(listed, list) and any(
            isinstance(entry, dict)
            and entry.get("credential_id") == credential.credential_id
            for entry in listed
        )

    async def _bind_authentication_identity(
        self,
        credential_id: str,
        credential: WebAuthnCredential,
        username: str | None,
        user_handle_b64: str | None,
    ) -> str:
        if username and credential.user_id != username:
            _logger.critical(
                f"SECURITY: credential {credential_id[:16]}... belongs to "
                f"{credential.user_id}, ceremony was started for {username} "
                f"(W3C §7.2 step 6.1)"
            )
            try:
                await audit_logger.log_security_event(
                    event_type="webauthn_credential_owner_mismatch",
                    username=username,
                    details={"credential_owner": credential.user_id},
                    severity="critical",
                )
            except Exception as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            raise WebAuthnError("Authentication failed")
        if not username:
            username = credential.user_id
            user_data = await db.get_user_safe(username)
            if not user_data:
                raise WebAuthnError("Authentication failed")
            if not User(**user_data).is_active:
                _logger.warning(
                    f"SECURITY: Blocked discoverable-flow authentication for disabled user {username}"
                )
                raise WebAuthnError("User account is disabled")
            if user_handle_b64:
                await self._verify_user_handle(user_handle_b64, username, user_data)
            else:
                _logger.debug(
                    f"Discoverable-flow assertion without userHandle for {username}; "
                    f"identity taken from the credential record"
                )
        if get_config().security.WEBAUTHN_MAX_CREDENTIAL_AGE > 0:
            credential_age = (datetime.now(UTC) - credential.created_at).total_seconds()
            if credential_age > get_config().security.WEBAUTHN_MAX_CREDENTIAL_AGE:
                raise WebAuthnError("Credential has expired")
        return username

    def _decode_authentication_auth_data(
        self, assertion_response: dict[str, Any], username: str
    ) -> bytes:
        authenticator_data = assertion_response.get("authenticatorData")
        if not authenticator_data:
            _logger.critical(f"SECURITY: Missing authenticatorData for user {username}")
            raise WebAuthnError("Missing authenticator data")
        try:
            auth_data_bytes = base64.urlsafe_b64decode(authenticator_data + "==")
        except Exception as e:
            _logger.critical(
                f"SECURITY: Invalid authenticatorData encoding for user {username}: {e}"
            )
            raise WebAuthnError("Invalid authenticator data encoding")
        if len(auth_data_bytes) < 37:
            _logger.critical(
                f"SECURITY: authenticatorData too short ({len(auth_data_bytes)} bytes) "
                f"for user {username}"
            )
            raise WebAuthnError("Invalid authenticator data")
        return auth_data_bytes

    def _verify_assertion_rp_id(
        self, auth_data_bytes: bytes, credential_id: str, username: str
    ) -> None:
        rp_id_hash = auth_data_bytes[:32]
        expected_rp_hash = hashlib.sha256(self.rp_id.encode()).digest()

        if not secrets.compare_digest(rp_id_hash, expected_rp_hash):
            _logger.critical(
                f"SECURITY ALERT: RP ID hash mismatch during authentication! "
                f"Expected RP ID: {self.rp_id}, credential: {credential_id[:16] if len(credential_id) > 16 else credential_id}..., "
                f"user: {username}. This indicates a potential cross-domain attack."
            )
            raise WebAuthnError(
                "RP ID verification failed. This credential was not created for this Relying Party."
            )

    async def _verify_assertion_presence(
        self, flags: int, credential_id: str, username: str
    ) -> None:
        if not (flags & 0x01):
            _logger.critical(
                f"SECURITY ALERT: User Present flag not set for user {username}! "
                f"This indicates user was not physically present during authentication."
            )
            raise WebAuthnError(
                "User presence verification failed. User must be physically present."
            )

        if not (flags & 0x04):
            _logger.critical(
                f"SECURITY ALERT: User Verified flag not set for user {username}! "
                f"This indicates biometric/PIN verification was not performed."
            )
            try:
                await audit_logger.log_security_event(
                    event_type="webauthn_uv_flag_missing",
                    username=username,
                    severity="critical",
                    details={
                        "reason": "authenticator did not report UV in flags byte",
                        "policy": "required",
                        "flags_byte": f"0x{flags:02x}",
                        "credential_id_prefix": (
                            credential_id[:16]
                            if credential_id and len(credential_id) > 16
                            else credential_id
                        ),
                    },
                )
            except Exception as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            raise WebAuthnError(
                "User verification failed. Biometric or PIN verification is required."
            )

    def _assertion_backup_flags(self, flags: int, username: str) -> tuple[bool, bool]:
        backup_eligible = bool(flags & 0x08)
        backup_state = bool(flags & 0x10)

        if backup_state and not backup_eligible:
            _logger.critical(
                f"SECURITY ALERT: Invalid backup state for user {username}! "
                f"BS=1 but BE=0 - this violates W3C WebAuthn specification. "
                f"Possible authenticator bug or tampering."
            )
            raise WebAuthnError(
                "Invalid authenticator data: backup state without eligibility."
            )

        if backup_eligible:
            _logger.info(
                f"Passkey backup status for user {username}: "
                f"eligible={backup_eligible}, synced={backup_state}"
            )
        return backup_eligible, backup_state

    def _log_assertion_extensions(
        self, auth_data_bytes: bytes, flags: int, username: str
    ) -> None:
        has_extensions = bool(flags & 0x80)
        if has_extensions:
            try:
                import cbor2

                extensions_offset = 37
                if len(auth_data_bytes) > extensions_offset:
                    extensions_bytes = auth_data_bytes[extensions_offset:]
                    extensions = cbor2.loads(extensions_bytes)
                    _logger.debug(
                        f"Parsed authenticator extensions: {list(extensions.keys())}"
                    )

                    if "credProtect" in extensions:
                        cred_protect_level = extensions["credProtect"]
                        _logger.info(
                            f"Credential protection level for user {username}: {cred_protect_level}"
                        )
                    if "largeBlob" in extensions:
                        _logger.debug(
                            f"Large blob extension present for user {username}"
                        )

            except Exception as ext_error:
                _logger.warning(
                    f"Failed to parse authenticator extensions: {ext_error}"
                )

    async def _verify_assertion_counter(
        self, auth_data_bytes: bytes, credential_id: str, credential: WebAuthnCredential
    ) -> None:
        new_sign_count = struct.unpack(">I", auth_data_bytes[33:37])[0]

        if (
            not get_config().security.WEBAUTHN_ALLOW_CREDENTIAL_CLONING
            and (new_sign_count or credential.sign_count)
            and new_sign_count <= credential.sign_count
        ):
            await self._disable_regressed_credential(credential_id, credential)
            raise WebAuthnError("Sign count verification failed")
        credential.sign_count = new_sign_count

    async def _disable_regressed_credential(
        self, credential_id: str, verified: WebAuthnCredential
    ) -> None:

        def disable(current_data: dict[str, Any]) -> dict[str, Any]:
            self._verify_authentication_credential_integrity(
                current_data, verified.user_id
            )
            current = WebAuthnCredential(
                **apply_backward_compatibility(dict(current_data))
            )
            self._verify_authentication_identity(current, verified)
            if current.sign_count != verified.sign_count:
                raise WebAuthnError("Signature counter changed during authentication")
            return {**current_data, "is_active": False}

        await atomic_update_with_retry(f"webauthn_credential:{credential_id}", disable)
        _logger.warning(
            "Disabled WebAuthn credential after a verified counter regression"
        )
        try:
            from ...auth.session import session_manager

            await session_manager.revoke_all_user_sessions(verified.user_id)
        except Exception as error:
            _logger.error(
                "Session revocation after WebAuthn counter regression failed (%s)",
                type(error).__name__,
            )

    async def _validate_authentication_auth_data(
        self,
        auth_data_bytes: bytes,
        response: WebAuthnAuthenticationResponse,
        credential: WebAuthnCredential,
        username: str,
    ) -> None:
        try:
            self._verify_assertion_rp_id(auth_data_bytes, response.id, username)
            flags = auth_data_bytes[32]
            await self._verify_assertion_presence(flags, response.id, username)
            backup_eligible, backup_state = self._assertion_backup_flags(
                flags, username
            )
            self._log_assertion_extensions(auth_data_bytes, flags, username)
            if (
                credential.backup_eligible != backup_eligible
                or credential.backup_state != backup_state
            ):
                _logger.info(
                    f"Backup state change detected for user {username}: "
                    f"BE: {credential.backup_eligible}->{backup_eligible}, "
                    f"BS: {credential.backup_state}->{backup_state}"
                )
                credential.backup_eligible = backup_eligible
                credential.backup_state = backup_state
        except WebAuthnError:
            raise
        except Exception as exc:
            _logger.critical(
                "SECURITY: authenticatorData validation error for user %s: %s",
                username,
                exc,
            )
            raise WebAuthnError("Invalid authenticator data") from exc

    def _load_assertion_public_key(
        self, credential: WebAuthnCredential, username: str
    ) -> "_AssertionPublicKey":
        from cryptography.hazmat.primitives import serialization

        try:
            public_key_der = base64.b64decode(credential.public_key)
            public_key = serialization.load_der_public_key(public_key_der)
        except Exception as e:
            _logger.critical(
                f"SECURITY: Failed to load public key for user {username}: {e}"
            )
            raise WebAuthnError("Invalid credential public key")
        self._verify_assertion_key_algorithm(public_key, credential.algorithm, username)
        return cast("_AssertionPublicKey", public_key)

    def _verify_assertion_key_algorithm(
        self, public_key: "PublicKeyTypes", algorithm: int, username: str
    ) -> None:
        from cryptography.hazmat.primitives.asymmetric import ec

        if isinstance(public_key, ec.EllipticCurvePublicKey):
            curve_name = public_key.curve.name
            expected_curves = {
                _COSE_ES256: "secp256r1",
                _COSE_ES384: "secp384r1",
                _COSE_ES512: "secp521r1",
            }

            expected_curve = expected_curves.get(algorithm)
            if expected_curve is None:
                _logger.critical(
                    "SECURITY: EC key does not support declared algorithm %s for user %s",
                    algorithm,
                    username,
                )
                raise WebAuthnError("Key type does not match algorithm")
            if curve_name != expected_curve:
                _logger.critical(
                    f"SECURITY ALERT: Curve/algorithm mismatch for user {username}! "
                    f"Algorithm {algorithm} expects curve {expected_curve}, but got {curve_name}. "
                    f"This may indicate database tampering or data corruption."
                )
                raise WebAuthnError(
                    "Cryptographic algorithm mismatch detected. "
                    "The credential's curve does not match its declared algorithm."
                )

            _logger.debug(
                f"Curve validation passed: {curve_name} matches algorithm {algorithm}"
            )
        else:
            from cryptography.hazmat.primitives.asymmetric import (
                ed25519 as _ed25519_guard,
            )
            from cryptography.hazmat.primitives.asymmetric import (
                rsa as _rsa_guard,
            )

            if isinstance(public_key, _ed25519_guard.Ed25519PublicKey):
                expected_alg = _COSE_EDDSA
            elif isinstance(public_key, _rsa_guard.RSAPublicKey):
                expected_alg = _COSE_RS256
            else:
                expected_alg = None
            if expected_alg is None or algorithm != expected_alg:
                _logger.critical(
                    f"SECURITY ALERT: Key type mismatch for user {username}! "
                    f"{type(public_key).__name__} with algorithm {algorithm}"
                )
                raise WebAuthnError("Key type does not match algorithm")

    def _decode_assertion_signature(
        self, signature_b64: str, algorithm: int, username: str
    ) -> bytes:
        try:
            signature_bytes = base64.urlsafe_b64decode(signature_b64 + "==")
        except Exception as e:
            _logger.critical(
                f"SECURITY: Invalid signature encoding for user {username}: {e}"
            )
            raise WebAuthnError("Invalid signature encoding")

        max_signature_lengths = {
            _COSE_ES256: 72,
            _COSE_ES384: 104,
            _COSE_ES512: 140,
            _COSE_EDDSA: 64,
            _COSE_RS256: 512,
        }
        max_len = max_signature_lengths.get(algorithm, 512)
        if len(signature_bytes) > max_len:
            _logger.critical(
                f"SECURITY: Signature length exceeds maximum for algorithm {algorithm}: "
                f"{len(signature_bytes)} bytes > {max_len} bytes (max for this algorithm)"
            )
            raise WebAuthnError("Invalid signature length")
        return signature_bytes

    def _assertion_signature_hash(
        self, algorithm: int, username: str
    ) -> "HashAlgorithm | None":
        from cryptography.hazmat.primitives import hashes

        hash_algo = None
        if algorithm == _COSE_ES256:
            hash_algo = hashes.SHA256()
        elif algorithm == _COSE_ES384:
            hash_algo = hashes.SHA384()
        elif algorithm == _COSE_ES512:
            hash_algo = hashes.SHA512()
        elif algorithm == _COSE_RS256:
            hash_algo = hashes.SHA256()
        elif algorithm == _COSE_EDDSA:
            hash_algo = None
        else:
            _logger.critical(
                f"SECURITY: Unsupported algorithm {algorithm} for user {username}"
            )
            raise WebAuthnError("Unsupported signature algorithm")

        _logger.debug(
            "Using algorithm %s with hash %s for user %s",
            algorithm,
            hash_algo.name if hash_algo is not None else "<pure-eddsa>",
            username,
        )
        return hash_algo

    def _verify_assertion_signature_bytes(
        self,
        public_key: "_AssertionPublicKey",
        credential: WebAuthnCredential,
        signature_bytes: bytes,
        signature_base: bytes,
    ) -> None:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ec

        algorithm = credential.algorithm
        username = credential.user_id
        hash_algo = self._assertion_signature_hash(algorithm, username)
        try:
            from cryptography.hazmat.primitives.asymmetric import (
                ed25519 as _ed25519,
            )

            if algorithm == _COSE_EDDSA:
                if not isinstance(public_key, _ed25519.Ed25519PublicKey):
                    raise WebAuthnError("EdDSA credential requires Ed25519 public key")
                public_key.verify(signature_bytes, signature_base)
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                public_key.verify(
                    signature_bytes,
                    signature_base,
                    ec.ECDSA(cast("HashAlgorithm", hash_algo)),
                )
            else:
                from cryptography.hazmat.primitives.asymmetric import (
                    padding,
                )

                cast("RSAPublicKey", public_key).verify(
                    signature_bytes,
                    signature_base,
                    padding.PKCS1v15(),
                    cast("HashAlgorithm", hash_algo),
                )

            _logger.debug(
                f"Cryptographic signature verification PASSED for user {username} (algorithm {algorithm})"
            )
        except InvalidSignature:
            _logger.critical(
                f"SECURITY ALERT: Cryptographic signature verification FAILED for user {username}! "
                f"This indicates an authentication bypass attempt or credential cloning."
            )
            raise WebAuthnError(
                "Cryptographic signature verification failed. "
                "This credential cannot be authenticated."
            )

    def _verify_authentication_signature(
        self,
        assertion_response: dict[str, Any],
        auth_data_bytes: bytes,
        client_data_bytes: bytes,
        credential: WebAuthnCredential,
    ) -> None:
        username = credential.user_id
        if not get_config().security.CRYPTO_SIGNATURE_VERIFICATION:
            _logger.warning(
                "SECURITY WARNING: Cryptographic signature verification is DISABLED! "
                "This severely weakens WebAuthn security. Enable CRYPTO_SIGNATURE_VERIFICATION in production."
            )
            return
        try:
            signature_b64 = assertion_response.get("signature")
            if not signature_b64:
                _logger.critical(
                    f"SECURITY: Missing signature in assertion for user {username}"
                )
                raise WebAuthnError("Missing signature in authentication response")

            client_data_hash = hashlib.sha256(client_data_bytes).digest()
            signature_base = auth_data_bytes + client_data_hash
            public_key = self._load_assertion_public_key(credential, username)
            signature_bytes = self._decode_assertion_signature(
                signature_b64, credential.algorithm, username
            )
            self._verify_assertion_signature_bytes(
                public_key, credential, signature_bytes, signature_base
            )
        except WebAuthnError:
            raise
        except Exception as exc:
            _logger.critical(
                "SECURITY: Signature verification error for user %s: %s", username, exc
            )
            raise WebAuthnError("Signature verification failed") from exc

    def _verify_authentication_identity(
        self, current: WebAuthnCredential, verified: WebAuthnCredential
    ) -> None:
        if not current.is_active:
            raise WebAuthnError("Credential was disabled during authentication")
        if (
            current.credential_id != verified.credential_id
            or current.user_id != verified.user_id
            or current.account_uuid != verified.account_uuid
            or current.public_key != verified.public_key
            or current.algorithm != verified.algorithm
        ):
            raise WebAuthnError("Credential changed during authentication")

    def _verify_authentication_commit(
        self, current: WebAuthnCredential, verified: WebAuthnCredential
    ) -> None:
        self._verify_authentication_identity(current, verified)
        if (
            not get_config().security.WEBAUTHN_ALLOW_CREDENTIAL_CLONING
            and (verified.sign_count != 0 or current.sign_count != 0)
            and verified.sign_count <= current.sign_count
        ):
            raise WebAuthnError("Signature counter changed during authentication")

    async def _persist_authenticated_credential(
        self, credential_id: str, credential: WebAuthnCredential
    ) -> None:
        new_last_used = datetime.now(UTC)
        new_sign_count = credential.sign_count

        def update_credential_func(current_data: dict[str, Any]) -> str:
            current_cred_dict = dict(current_data)

            self._verify_authentication_credential_integrity(
                current_cred_dict, credential.user_id
            )

            current_cred_dict = apply_backward_compatibility(current_cred_dict)
            current_credential = WebAuthnCredential(**current_cred_dict)
            self._verify_authentication_commit(current_credential, credential)

            current_credential.last_used = new_last_used
            current_credential.sign_count = new_sign_count
            current_credential.backup_eligible = credential.backup_eligible
            current_credential.backup_state = credential.backup_state

            return CryptoUtils.encrypt_data(json.dumps(current_credential.to_dict()))

        credential_key = f"webauthn_credential:{credential_id}"
        await atomic_update_with_retry(credential_key, update_credential_func)
        _logger.debug(f"Atomic credential update successful for {credential_id}")

    async def _load_authenticated_user(self, credential: WebAuthnCredential) -> User:
        user_data = await db.get_user_safe(credential.user_id)
        if not user_data:
            raise WebAuthnError("User not found")

        user = User(**user_data)
        if not user.is_active:
            fresh_user_data = await db.get_user_safe(credential.user_id)
            if not fresh_user_data:
                raise WebAuthnError("User not found")

            fresh_user = User(**fresh_user_data)
            if not fresh_user.is_active:
                _logger.warning(
                    f"SECURITY: Blocked authentication for disabled user {credential.user_id} (TOCTOU check)"
                )
                raise WebAuthnError("User account is disabled")
            _logger.info(
                f"User {credential.user_id} was re-enabled during authentication - allowing"
            )
            user = fresh_user

        if credential.account_uuid is not None and (
            user.uuid != credential.account_uuid or user.username != credential.user_id
        ):
            raise WebAuthnError("Credential account identity changed")

        _logger.info(
            f"WebAuthn authentication successful for user: {credential.user_id}"
        )
        return user

    async def verify_authentication(
        self,
        response: WebAuthnAuthenticationResponse,
        username: str | None = None,
        *,
        ceremony_binding: str | None = None,
        require_ceremony_binding: bool = False,
    ) -> tuple[bool, User | None]:
        _verify_start = monotonic()
        _MIN_VERIFY_SECONDS = 0.250
        try:
            identifier = username or _anonymous_rate_identifier()
            await self._check_rate_limit(identifier, "authentication")
            if not response.id or not response.raw_id or not response.response:
                _logger.warning(
                    "WebAuthn authentication verification failed: missing required fields"
                )
                raise WebAuthnError("Missing required authentication fields")
            client_data_bytes, client_data = self._decode_authentication_client_data(
                response, username
            )
            await self._validate_authentication_origin(client_data, username)
            username = await self._consume_authentication_challenge(
                client_data,
                username,
                ceremony_binding,
                require_ceremony_binding=require_ceremony_binding,
            )
            user_handle_b64 = await self._check_authentication_user(
                response.response, username
            )
            credential = await self._load_authentication_credential(
                response.id, username
            )
            username = await self._bind_authentication_identity(
                response.id, credential, username, user_handle_b64
            )
            auth_data_bytes = self._decode_authentication_auth_data(
                response.response, username
            )
            await self._validate_authentication_auth_data(
                auth_data_bytes, response, credential, username
            )
            self._verify_authentication_signature(
                response.response, auth_data_bytes, client_data_bytes, credential
            )
            await self._verify_assertion_counter(
                auth_data_bytes, response.id, credential
            )
            await self._persist_authenticated_credential(response.id, credential)
            user = await self._load_authenticated_user(credential)
            return True, user
        except Exception as e:
            _logger.error(f"WebAuthn authentication verification failed: {e}")
            _logger.debug("WebAuthn verification error details:", exc_info=True)
            _elapsed = monotonic() - _verify_start
            _remaining = _MIN_VERIFY_SECONDS - _elapsed
            if _remaining > 0:
                await asyncio.sleep(_remaining)
            return False, None

    async def verify_authentication_enhanced(
        self,
        response: WebAuthnAuthenticationResponse,
        client_ip: str | None = None,
        user_agent: str | None = None,
        username: str | None = None,
        ceremony_binding: str | None = None,
    ) -> dict[str, Any]:
        try:
            success, user = await self.verify_authentication(
                response, username, ceremony_binding=ceremony_binding
            )

            if success and user:
                return {"success": True, "user": user, "failure_reason": None}
            return {
                "success": False,
                "user": None,
                "failure_reason": "authentication_failed",
            }
        except Exception as e:
            _logger.error(f"Enhanced authentication verification failed: {e}")
            return {"success": False, "user": None, "failure_reason": str(e)}

    async def get_user_credentials(self, username: str) -> list[WebAuthnCredential]:
        return await self._get_user_credentials(username)

    async def _get_user_credentials(self, username: str) -> list[WebAuthnCredential]:
        user_data = await db.get_user_safe(username)
        user_uuid = user_data.get("uuid") if user_data else None

        creds_data = None
        if user_uuid:
            creds_data = await db.get(f"user_webauthn_creds:{user_uuid}")

        if creds_data is None:
            creds_data = await db.get(f"user_webauthn_creds:{username}")

        if not creds_data:
            return []

        credentials = []
        for cred_data in creds_data:
            try:
                cred_data = apply_backward_compatibility(cred_data)
                credentials.append(WebAuthnCredential.from_dict(cred_data))
            except Exception as e:
                _logger.warning(f"Invalid credential data for user {username}: {e}")

        return credentials

    async def _save_user_credentials(
        self,
        username: str,
        credentials: list[WebAuthnCredential],
        *,
        expected_uuid: str | None = None,
    ) -> None:
        user_data = await db.get_user_safe(username)
        user_uuid = user_data.get("uuid") if user_data else None
        if expected_uuid is not None and user_uuid != expected_uuid:
            raise WebAuthnError("Credential account identity changed")

        creds_data = [cred.to_dict() for cred in credentials]

        creds_key = f"user_webauthn_creds:{user_uuid or username}"

        existing = await db.get(creds_key)
        if existing is not None:
            try:
                await atomic_update_with_retry(creds_key, lambda _current: creds_data)
            except AtomicKeyMissing as e:
                if not await db.set_nx(creds_key, creds_data):
                    raise WebAuthnError(
                        "Credential list write was not confirmed"
                    ) from e
        elif not await db.set_nx(creds_key, creds_data):
            raise WebAuthnError("Credential list write was not confirmed")

        if user_uuid and user_uuid != username:
            try:
                if await db.set(f"webauthn_user_index:{username}", user_uuid):
                    legacy_key = f"user_webauthn_creds:{username}"
                    if await db.get(legacy_key) is not None:
                        await db.delete(legacy_key)
            except Exception as error:
                _logger.warning(
                    "Could not migrate legacy passkey metadata (%s)",
                    type(error).__name__,
                )

        _logger.debug(f"Saved {len(credentials)} credentials for user {username}")

    async def revoke_credential(self, user: User, credential_id: str) -> bool:
        try:
            async with account_lock(user.username):
                return await self.revoke_credential_locked(user, credential_id)
        except (OSError, TimeoutError) as error:
            _logger.warning("Could not lock passkey account (%s)", type(error).__name__)
            return False

    async def revoke_credential_locked(self, user: User, credential_id: str) -> bool:
        try:
            user_creds = await self._get_user_credentials(user.username)
            updated_creds = [
                cred for cred in user_creds if cred.credential_id != credential_id
            ]
            listed = len(updated_creds) != len(user_creds)
            if not await self._delete_credential_record(
                user, credential_id, listed=listed
            ):
                return False
            if listed:
                await self._save_user_credentials(
                    user.username,
                    updated_creds,
                    expected_uuid=(
                        user.uuid if "uuid" in user.model_fields_set else None
                    ),
                )

            _logger.info("Revoked WebAuthn credential for user %s", user.username)
            return True
        except Exception as error:
            _logger.warning(
                "WebAuthn credential revocation failed (%s)", type(error).__name__
            )
            return False

    async def list_user_credentials(self, user: User) -> list[dict[str, Any]]:
        credentials = await self._get_user_credentials(user.username)

        return [
            {
                "id": cred.credential_id,
                "name": cred.name,
                "created_at": cred.created_at,
                "last_used": cred.last_used,
                "is_active": cred.is_active,
            }
            for cred in credentials
        ]

    async def generate_recovery_codes(self, user: User) -> list[str]:
        try:
            recovery_codes = []
            for _ in range(10):
                code = (
                    base64.urlsafe_b64encode(secrets.token_bytes(6))
                    .decode()[:8]
                    .upper()
                )
                recovery_codes.append(code)

            hashed_codes = []
            for code in recovery_codes:
                hashed_code = await hash_password_async(code)
                hashed_codes.append(
                    {
                        "code_hash": hashed_code,
                        "used": False,
                        "created_at": datetime.now(UTC).isoformat(),
                        "used_at": None,
                    }
                )

            recovery_key = f"webauthn_recovery:{user.username}"
            async with webauthn_storage_lock(recovery_key):
                saved = await db.set_durable(
                    recovery_key,
                    {
                        "codes": hashed_codes,
                        "generated_at": datetime.now(UTC).isoformat(),
                        "user_id": user.username,
                    },
                )
                if saved is not True:
                    raise WebAuthnError("Recovery code storage was not confirmed")

            await audit_logger.log_security_event(
                event_type="webauthn_recovery_codes_generated",
                username=user.username,
                details={"codes_count": len(recovery_codes)},
                severity="medium",
            )

            _logger.info(
                f"Generated {len(recovery_codes)} WebAuthn recovery codes for user: {user.username}"
            )
            return recovery_codes

        except Exception as error:
            _logger.warning(
                "WebAuthn recovery code generation failed (%s)", type(error).__name__
            )
            raise WebAuthnError("Failed to generate recovery codes") from error

    @staticmethod
    async def _match_recovery_code(
        codes: list[dict[str, Any]], recovery_code: str
    ) -> int | None:
        normalized_code = recovery_code.strip().upper()
        matched_index = None
        for index, entry in enumerate(codes):
            matches = await verify_password_async(normalized_code, entry["code_hash"])
            if matches and not entry.get("used", False) and matched_index is None:
                matched_index = index
        return matched_index

    @staticmethod
    async def _consume_recovery_code(
        key: str, index: int, expected_hash: str, generated_at: str | None
    ) -> None:
        async with webauthn_storage_lock(key):
            current = await db.get(key)
            if (
                not isinstance(current, dict)
                or current.get("generated_at") != generated_at
            ):
                raise WebAuthnError("Recovery code set changed")
            codes = current.get("codes")
            if not isinstance(codes, list) or index >= len(codes):
                raise WebAuthnError("Recovery code set changed")
            code = codes[index]
            if code.get("code_hash") != expected_hash or code.get("used", False):
                raise WebAuthnError("Recovery code changed or is already used")
            updated_codes = list(codes)
            updated_codes[index] = {
                **code,
                "used": True,
                "used_at": datetime.now(UTC).isoformat(),
            }
            if (
                await db.replace_matching_durable(
                    key, current, {**current, "codes": updated_codes}
                )
                is not True
            ):
                raise WebAuthnError("Recovery code consumption was not confirmed")

    async def verify_recovery_code(self, username: str, recovery_code: str) -> bool:
        try:
            await self._check_rate_limit(username, "recovery")
            key = f"webauthn_recovery:{username}"
            recovery_data = await db.get(key)
            codes = (
                recovery_data.get("codes") if isinstance(recovery_data, dict) else None
            )
            if not isinstance(codes, list) or not codes:
                return False

            index = await self._match_recovery_code(codes, recovery_code)
            if index is None:
                await audit_logger.log_security_event(
                    event_type="webauthn_recovery_code_invalid",
                    username=username,
                    severity="high",
                )
                return False

            await self._consume_recovery_code(
                key, index, codes[index]["code_hash"], recovery_data.get("generated_at")
            )
            await audit_logger.log_security_event(
                event_type="webauthn_recovery_code_used",
                username=username,
                details={"code_index": index},
                severity="medium",
            )
            return True
        except Exception as error:
            _logger.warning(
                "WebAuthn recovery code verification failed (%s)", type(error).__name__
            )
            return False

    async def get_hardware_key_status(self, username: str) -> dict[str, Any]:
        try:
            credentials = await self._get_user_credentials(username)

            platform_credentials = []
            cross_platform_credentials = []

            for cred in credentials:
                if cred.authenticator_attachment == "platform":
                    platform_credentials.append(
                        {
                            "id": cred.credential_id[:8]
                            + "...",
                            "name": cred.credential_name,
                            "created_at": cred.created_at,
                            "last_used": cred.last_used,
                        }
                    )
                else:
                    cross_platform_credentials.append(
                        {
                            "id": cred.credential_id[:8]
                            + "...",
                            "name": cred.credential_name,
                            "created_at": cred.created_at,
                            "last_used": cred.last_used,
                        }
                    )

            return {
                "total_credentials": len(credentials),
                "platform_credentials": platform_credentials,
                "cross_platform_credentials": cross_platform_credentials,
                "has_platform_auth": len(platform_credentials) > 0,
                "has_external_keys": len(cross_platform_credentials) > 0,
                "recommendation": self._get_recovery_recommendation(
                    len(platform_credentials), len(cross_platform_credentials)
                ),
            }

        except Exception as e:
            _logger.error(f"Error getting hardware key status for user {username}: {e}")
            return {
                "total_credentials": 0,
                "platform_credentials": [],
                "cross_platform_credentials": [],
                "has_platform_auth": False,
                "has_external_keys": False,
                "error": "Unable to retrieve credential status",
            }

    def _get_recovery_recommendation(
        self, platform_count: int, external_count: int
    ) -> str:
        if platform_count == 0 and external_count == 0:
            return "No authenticators configured. Please register at least one WebAuthn credential."
        if platform_count > 0 and external_count == 0:
            return "Consider adding a hardware security key as backup for your device biometrics."
        if platform_count == 0 and external_count > 0:
            return (
                "Consider enabling device biometrics as backup for your hardware key."
            )
        if platform_count >= 1 and external_count >= 1:
            return (
                "Good setup! You have both device biometrics and hardware key backup."
            )
        return "Consider adding additional backup authentication methods."

    def _validate_registration_request(
        self, user: User, response: WebAuthnRegistrationResponse
    ) -> bool:
        try:
            if not user or not user.username or not user.is_active:
                return False

            if (
                not response
                or not response.id
                or not response.raw_id
                or not response.response
            ):
                return False

            if len(response.id) < 16 or len(response.id) > 1024:
                return False

            if response.type != "public-key":
                return False

            return True

        except Exception as e:
            _logger.error(f"Registration request validation error: {e}")
            return False

    async def _validate_registration_response(
        self, response: WebAuthnRegistrationResponse
    ) -> "ValidationResult":
        try:
            if not response.response:
                _logger.error(
                    "Registration validation failed: response object is empty/missing"
                )
                return create_webauthn_validation_result(
                    False, "Missing response object"
                )

            attestation_response = response.response

            required_fields = ["clientDataJSON", "attestationObject"]
            for field in required_fields:
                if field not in attestation_response:
                    _logger.error(
                        f"Registration validation failed: missing field '{field}'. "
                        f"Present keys: {list(attestation_response.keys())}"
                    )
                    return create_webauthn_validation_result(
                        False, f"Missing required field: {field}"
                    )

            try:
                base64.urlsafe_b64decode(
                    attestation_response["attestationObject"] + "=="
                )
            except Exception as e:
                _logger.error(
                    f"Registration validation failed: attestationObject base64 decode error: {e}"
                )
                return create_webauthn_validation_result(
                    False, f"Invalid base64 encoding in attestationObject: {e}"
                )

            return create_webauthn_validation_result(True)

        except Exception as e:
            _logger.error(f"Registration response validation error: {e}")
            return create_webauthn_validation_result(False, f"Validation error: {e}")

    @staticmethod
    def _parse_webauthn_client_data(encoded: object) -> tuple[bytes, dict[str, Any]]:
        if not isinstance(encoded, str):
            raise ValueError("Expected clientDataJSON to be a base64 string")
        security_cfg = get_config().security
        max_size = security_cfg.WEBAUTHN_MAX_CLIENT_DATA_SIZE
        if len(encoded) > ((max_size + 2) // 3) * 4:
            raise ValueError(f"clientDataJSON too large (max {max_size} decoded bytes)")
        raw = base64.urlsafe_b64decode(encoded + "==")
        if len(raw) > max_size:
            raise ValueError(f"clientDataJSON too large (max {max_size} decoded bytes)")
        data = safe_json_loads(
            raw.decode("utf-8"),
            max_depth=security_cfg.WEBAUTHN_MAX_JSON_RECURSION_DEPTH,
        )
        if not isinstance(data, dict):
            raise ValueError("Expected clientDataJSON to contain a JSON object")
        return raw, data

    async def _validate_client_data_json(
        self, client_data_json: str, expected_type: str
    ) -> "ValidationResult":
        try:
            raw_client_data, client_data = self._parse_webauthn_client_data(
                client_data_json
            )
        except Exception as error:
            return create_webauthn_validation_result(
                False, f"Invalid client data JSON: {error}"
            )
        validation = await self._validate_client_data_fields(client_data, expected_type)
        if validation.is_valid:
            validation.data.update(
                raw_client_data=raw_client_data, challenge=client_data["challenge"]
            )
        return validation

    async def _validate_client_data_fields(
        self, client_data: dict[str, Any], expected_type: str
    ) -> "ValidationResult":
        try:
            required_fields = ["type", "challenge", "origin"]
            for field in required_fields:
                if field not in client_data:
                    return create_webauthn_validation_result(
                        False, f"Missing required field: {field}"
                    )

            if client_data["type"] != expected_type:
                return create_webauthn_validation_result(
                    False, f"Invalid ceremony type: {client_data['type']}"
                )

            origin = client_data["origin"]
            if not await self._validate_origin(origin):
                return create_webauthn_validation_result(
                    False, f"Invalid origin: {origin}"
                )

            top_origin = client_data.get("topOrigin")
            if top_origin or client_data.get("crossOrigin") is True:
                if not getattr(
                    get_config().security, "WEBAUTHN_ALLOW_CROSS_ORIGIN_IFRAME", False
                ):
                    return create_webauthn_validation_result(
                        False, "Cross-origin iframe WebAuthn is not allowed"
                    )
                if top_origin and not await self._validate_origin(top_origin):
                    return create_webauthn_validation_result(
                        False, f"Invalid top origin: {top_origin}"
                    )

            challenge = client_data["challenge"]
            if not self._validate_challenge_format(challenge):
                return create_webauthn_validation_result(
                    False, "Invalid challenge format"
                )

            if "tokenBinding" in client_data:
                token_binding = client_data["tokenBinding"]
                if not self._validate_token_binding(token_binding):
                    return create_webauthn_validation_result(
                        False, "Invalid token binding"
                    )

            return create_webauthn_validation_result(True)

        except Exception as e:
            _logger.error(f"Client data validation error: {e}")
            return create_webauthn_validation_result(False, f"Validation error: {e}")

    async def _validate_attestation_object(
        self,
        attestation_object: str,
        client_data_hash: bytes,
        *,
        expected_attestation_pref: str = "none",
    ) -> "ValidationResult":
        try:
            import cbor2

            try:
                attestation_bytes = base64.urlsafe_b64decode(attestation_object + "==")
                attestation_obj = cbor2.loads(attestation_bytes)
            except Exception as e:
                return create_webauthn_validation_result(
                    False, f"Invalid attestation object: {e}"
                )

            required_fields = ["fmt", "authData", "attStmt"]
            for field in required_fields:
                if field not in attestation_obj:
                    return create_webauthn_validation_result(
                        False, f"Missing required field: {field}"
                    )

            fmt = attestation_obj["fmt"]
            valid_formats = [
                "none",
                "packed",
                "tpm",
                "android-key",
                "android-safetynet",
                "fido-u2f",
                "apple",
            ]
            if fmt not in valid_formats:
                return create_webauthn_validation_result(
                    False, f"Unsupported attestation format: {fmt}"
                )

            require_model = (
                expected_attestation_pref == "direct" or _aaguid_pinning_active()
            )
            if require_model and fmt == "none":
                _logger.critical(
                    "SECURITY: Enrolment requested attestation="
                    "'direct' but client returned fmt='none'. Possible "
                    "AAGUID-spoofing attempt — rejecting."
                )
                usable = sorted(
                    f
                    for f in get_config().security.WEBAUTHN_ACCEPTED_ATTESTATION_FORMATS
                    if f.lower() != "none"
                )
                return create_webauthn_validation_result(
                    False,
                    "Attestation format 'none' is not acceptable for "
                    "enrolment while AAGUID pinning is enabled. Re-register using "
                    "a security key that supports "
                    f"{'/'.join(usable)} attestation, or enrol from a phone "
                    "using 'Scan with Phone'.",
                )

            auth_data = attestation_obj["authData"]
            if not isinstance(
                auth_data, bytes
            ) or not self._validate_authenticator_data(auth_data):
                return create_webauthn_validation_result(
                    False, "Invalid authenticator data"
                )

            expected_aaguid = None
            if require_model:
                if self._attested_credential_id(auth_data) is None:
                    return create_webauthn_validation_result(
                        False, "Missing attested AAGUID"
                    )
                expected_aaguid = auth_data[37:53]
            if require_model or fmt in {"packed", "fido-u2f", "android-key"}:
                cert_validation = await self._validate_certificate_chain(
                    attestation_obj["attStmt"], fmt, expected_aaguid=expected_aaguid
                )
                if not cert_validation.is_valid:
                    return create_webauthn_validation_result(
                        False, f"Certificate validation failed: {cert_validation.error}"
                    )

            signature_validation = await self._validate_attestation_signature(
                attestation_obj, client_data_hash
            )
            if not signature_validation.is_valid:
                return create_webauthn_validation_result(
                    False, f"Signature validation failed: {signature_validation.error}"
                )

            return create_webauthn_validation_result(
                True, data={"auth_data": auth_data}
            )

        except Exception as e:
            _logger.error(f"Attestation object validation error: {e}")
            return create_webauthn_validation_result(False, f"Validation error: {e}")

    async def _validate_certificate_chain(
        self, att_stmt: dict, fmt: str, *, expected_aaguid: bytes | None = None
    ) -> "ValidationResult":
        try:
            from cryptography import x509

            certificates = []
            if fmt in {"packed", "fido-u2f", "tpm"} and "x5c" in att_stmt:
                invalid_certificate = (
                    "Invalid U2F certificate"
                    if fmt == "fido-u2f"
                    else "Invalid certificate in chain"
                )
                for cert_der in att_stmt["x5c"]:
                    try:
                        certificates.append(x509.load_der_x509_certificate(cert_der))
                    except Exception as exc:
                        return create_webauthn_validation_result(
                            False, f"{invalid_certificate}: {exc}"
                        )

            if not certificates:
                if expected_aaguid is not None:
                    return create_webauthn_validation_result(
                        False, "Model pinning requires certified attestation"
                    )
                return create_webauthn_validation_result(
                    True, "No certificate chain to validate"
                )

            leaf_cert = certificates[0]

            try:
                now = datetime.now(UTC)
                if leaf_cert.not_valid_after_utc <= now:
                    return create_webauthn_validation_result(
                        False, "Certificate has expired"
                    )
                if leaf_cert.not_valid_before_utc > now:
                    return create_webauthn_validation_result(
                        False, "Certificate not yet valid"
                    )

                try:
                    key_usage = leaf_cert.extensions.get_extension_for_oid(
                        x509.ExtensionOID.KEY_USAGE
                    ).value
                    if not key_usage.digital_signature:
                        return create_webauthn_validation_result(
                            False, "Certificate lacks digital signature capability"
                        )
                except x509.ExtensionNotFound:
                    _logger.debug(
                        "Certificate missing key usage extension - this is acceptable but not recommended"
                    )

                try:
                    for extension in leaf_cert.extensions:
                        if "1.3.6.1.4.1.45724" in str(
                            extension.oid
                        ):
                            _logger.debug(f"Found FIDO extension: {extension.oid}")
                except Exception as e:
                    _logger.debug(f"Could not check for FIDO extensions: {e}")

                try:
                    san_ext = leaf_cert.extensions.get_extension_for_oid(
                        x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                    ).value
                    for name in san_ext:
                        if isinstance(name, x509.DNSName):
                            dns_name = name.value.lower()
                            if any(
                                suspicious in dns_name
                                for suspicious in [
                                    "localhost",
                                    "127.0.0.1",
                                    "example.com",
                                ]
                            ):
                                return create_webauthn_validation_result(
                                    False, f"Suspicious SAN DNS name: {dns_name}"
                                )
                except x509.ExtensionNotFound:
                    _logger.debug(
                        "Certificate has no Subject Alternative Names - this is normal for WebAuthn"
                    )

            except Exception as e:
                return create_webauthn_validation_result(
                    False, f"Certificate validation failed: {e}"
                )

            try:
                await asyncio.to_thread(
                    self._verify_attestation_chain_sync,
                    leaf_cert,
                    certificates[1:],
                    expected_aaguid=expected_aaguid,
                )
            except Exception as e:
                _logger.warning(f"Certificate chain validation failed: {e}")
                if (
                    expected_aaguid is not None
                    or get_config().security.WEBAUTHN_STRICT_CERTIFICATE_VALIDATION
                ):
                    return create_webauthn_validation_result(
                        False, f"Certificate chain validation failed: {e}"
                    )

            return create_webauthn_validation_result(
                True, "Certificate chain validation successful"
            )

        except ImportError:
            _logger.warning("Certificate validation requires cryptography library")
            return create_webauthn_validation_result(
                False, "Certificate validation requires cryptography"
            )
        except Exception as e:
            _logger.error(f"Certificate chain validation error: {e}")
            return create_webauthn_validation_result(
                False, f"Certificate validation error: {e}"
            )

    @staticmethod
    def _load_attestation_trust_roots() -> list:
        from pathlib import Path

        from cryptography import x509

        roots_dir = get_config().security.WEBAUTHN_ATTESTATION_ROOTS_DIR
        if not roots_dir:
            return []
        roots = []
        for path in sorted(Path(roots_dir).glob("*")):
            if not path.is_file():
                continue
            try:
                raw = path.read_bytes()
                if b"-----BEGIN" in raw:
                    roots.extend(x509.load_pem_x509_certificates(raw))
                else:
                    roots.append(x509.load_der_x509_certificate(raw))
            except Exception as exc:
                _logger.warning(
                    "Skipping unreadable attestation root %s: %s", path.name, exc
                )
        return roots

    def _verify_attestation_chain_sync(
        self, leaf_cert, intermediates: list, *, expected_aaguid: bytes | None = None
    ) -> None:
        from datetime import datetime as _dt

        from cryptography import x509 as _x509
        from cryptography.x509.verification import (
            Criticality,
            ExtensionPolicy,
            PolicyBuilder,
            Store,
        )

        roots = self._load_attestation_trust_roots()
        if expected_aaguid is not None:
            if not roots:
                raise ValueError("Model pinning requires configured attestation roots")
            attestation_aaguid = leaf_cert.extensions.get_extension_for_oid(
                _x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")
            )
            if (
                attestation_aaguid.critical
                or not isinstance(attestation_aaguid.value, _x509.UnrecognizedExtension)
                or attestation_aaguid.value.value != b"\x04\x10" + expected_aaguid
            ):
                raise ValueError(
                    "Attestation certificate does not identify this authenticator model"
                )
        if roots:

            def _must_be_ca(_policy, _cert, ext) -> None:
                if not ext.ca:
                    raise ValueError("issuer certificate is not a CA")

            ca_policy = ExtensionPolicy.permit_all().require_present(
                _x509.BasicConstraints, Criticality.AGNOSTIC, _must_be_ca
            )
            verifier = (
                PolicyBuilder()
                .store(Store(roots))
                .time(_dt.now(UTC))
                .extension_policies(
                    ca_policy=ca_policy,
                    ee_policy=ExtensionPolicy.permit_all(),
                )
                .build_client_verifier()
            )
            verified = verifier.verify(leaf_cert, intermediates)
            _logger.debug(
                "Attestation chain anchored at configured root, length %d",
                len(verified.chain),
            )
            return

        chain = [leaf_cert, *intermediates]
        for child, parent in itertools.pairwise(chain):
            child.verify_directly_issued_by(parent)
        _logger.warning(
            "Attestation x5c chain (%d certs) is internally consistent but "
            "WEBAUTHN_ATTESTATION_ROOTS_DIR is empty - no trust anchor was "
            "checked, so the authenticator vendor is NOT verified.",
            len(chain),
        )

    def _validate_authenticator_data(self, auth_data: bytes) -> bool:
        try:
            if (
                len(auth_data) < 37
            ):
                return False

            rp_id_hash = auth_data[:32]
            expected_rp_hash = hashlib.sha256(self.rp_id.encode()).digest()

            if not secrets.compare_digest(rp_id_hash, expected_rp_hash):
                _logger.warning("RP ID hash mismatch in authenticator data")
                return False

            flags = auth_data[32]

            if not (flags & 0x01):
                _logger.warning("User present flag not set")
                return False

            if get_config().security.WEBAUTHN_REQUIRE_USER_VERIFICATION and not (
                flags & 0x04
            ):
                _logger.warning("User verified flag not set but required")
                return False

            if (flags & 0x10) and not (flags & 0x08):
                _logger.warning("Backup state flag set without backup eligibility")
                return False

            return True

        except Exception as e:
            _logger.error(f"Authenticator data validation error: {e}")
            return False

    @staticmethod
    def _attested_credential_id(auth_data: bytes) -> bytes | None:
        if len(auth_data) < 55 or not (auth_data[32] & 0x40):
            return None
        length = int.from_bytes(auth_data[53:55], "big")
        if length == 0 or length > 1023 or len(auth_data) < 55 + length:
            return None
        return bytes(auth_data[55 : 55 + length])

    async def _validate_attestation_signature(
        self, attestation_obj: dict, client_data_hash: bytes
    ) -> "ValidationResult":
        try:
            fmt = attestation_obj["fmt"]
            att_stmt = attestation_obj["attStmt"]
            auth_data = attestation_obj["authData"]

            if fmt == "none":
                return create_webauthn_validation_result(
                    True, "No signature validation required for 'none' format"
                )

            if "sig" not in att_stmt:
                return create_webauthn_validation_result(
                    False, "Missing signature in attestation statement"
                )

            signature = att_stmt["sig"]
            if len(signature) < 32 or len(signature) > 512:
                return create_webauthn_validation_result(
                    False, "Invalid signature length"
                )

            accepted_formats = {
                f.lower()
                for f in (
                    get_config().security.WEBAUTHN_ACCEPTED_ATTESTATION_FORMATS or []
                )
            }
            if fmt.lower() not in accepted_formats:
                _logger.warning(
                    f"Rejecting attestation format '{fmt}' — not in allow-list "
                    f"{sorted(accepted_formats)}"
                )
                return create_webauthn_validation_result(
                    False,
                    f"Unsupported attestation format '{fmt}'. "
                    "Register with a passkey that produces a supported format "
                    "(packed, fido-u2f, tpm, or none).",
                )

            if fmt == "packed" and "x5c" in att_stmt:
                return await self._verify_packed_attestation_signature(
                    att_stmt, auth_data, client_data_hash
                )

            if fmt == "fido-u2f" and "x5c" in att_stmt:
                return await self._verify_fido_u2f_attestation_signature(
                    att_stmt, auth_data, client_data_hash
                )

            if fmt == "tpm":
                return await self._verify_tpm_attestation_signature(
                    att_stmt, auth_data, client_data_hash
                )

            if fmt == "packed" and "x5c" not in att_stmt:
                return await self._verify_self_attestation_signature(
                    att_stmt, auth_data, client_data_hash
                )

            _logger.warning(
                f"Allow-listed format '{fmt}' has no per-format verifier — rejecting"
            )
            return create_webauthn_validation_result(
                False,
                f"Attestation format '{fmt}' has no verifier implemented",
            )

        except Exception as e:
            _logger.error(f"Attestation signature validation error: {e}")
            return create_webauthn_validation_result(
                False, f"Signature validation error: {e}"
            )

    async def _verify_self_attestation_signature(
        self, att_stmt: dict, auth_data: bytes, client_data_hash: bytes
    ) -> "ValidationResult":
        try:
            import cbor2
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import serialization

            from .crypto import convert_cose_to_der

            sig = att_stmt.get("sig")
            alg = att_stmt.get("alg")
            if sig is None or alg is None:
                return create_webauthn_validation_result(
                    False, "Self-attestation missing sig/alg"
                )

            if len(auth_data) < 37:
                return create_webauthn_validation_result(
                    False, "authData too short for self-attestation"
                )
            flags = auth_data[32]
            if not (flags & 0x40):
                return create_webauthn_validation_result(
                    False, "Self-attestation requires AT flag in authData"
                )
            offset = 37 + 16
            if len(auth_data) < offset + 2:
                return create_webauthn_validation_result(
                    False, "authData truncated before credentialIdLength"
                )
            cred_id_len = int.from_bytes(auth_data[offset : offset + 2], "big")
            offset += 2 + cred_id_len
            if len(auth_data) < offset + 1:
                return create_webauthn_validation_result(
                    False, "authData truncated before credentialPublicKey"
                )
            cose_bytes = auth_data[offset:]
            try:
                cose_key = cbor2.loads(cose_bytes)
            except Exception as cose_err:
                return create_webauthn_validation_result(
                    False, f"Cannot CBOR-decode credentialPublicKey: {cose_err}"
                )
            if not isinstance(cose_key, dict):
                return create_webauthn_validation_result(
                    False, "credentialPublicKey is not a CBOR map"
                )

            try:
                der_b64, key_alg = await convert_cose_to_der(cose_key)
            except Exception as der_err:
                return create_webauthn_validation_result(
                    False, f"Cannot convert credentialPublicKey to DER: {der_err}"
                )

            if int(key_alg) != int(alg):
                return create_webauthn_validation_result(
                    False,
                    f"attStmt.alg ({alg}) does not match credentialPublicKey alg "
                    f"({key_alg}) — W3C §8.2 Step 4 violation.",
                )

            der_bytes = base64.b64decode(der_b64)
            public_key = serialization.load_der_public_key(der_bytes)

            signed_data = auth_data + client_data_hash

            try:
                await _verify_cose_signature_async(
                    public_key, sig, signed_data, int(alg)
                )
            except InvalidSignature:
                _logger.critical(
                    "AP-P1-008: self-attestation signature INVALID — "
                    "credentialPublicKey did not sign authData||clientDataHash"
                )
                return create_webauthn_validation_result(
                    False, "Self-attestation signature verification failed"
                )

            return create_webauthn_validation_result(
                True, "Self-attestation signature verified (W3C §8.2 Step 4)"
            )

        except Exception as e:
            _logger.error(f"Self-attestation verification error: {e}")
            return create_webauthn_validation_result(
                False, f"Self-attestation verification error: {e}"
            )

    async def _verify_packed_attestation_signature(
        self, att_stmt: dict, auth_data: bytes, client_data_hash: bytes
    ) -> "ValidationResult":
        try:
            from cryptography import x509
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric import ec, rsa

            x5c = att_stmt["x5c"]
            if not x5c or len(x5c) == 0:
                return create_webauthn_validation_result(
                    False, "Empty certificate chain in packed attestation"
                )

            try:
                attestation_cert = x509.load_der_x509_certificate(x5c[0])
            except Exception as cert_error:
                _logger.warning(
                    f"Failed to parse attestation certificate: {cert_error}"
                )
                return create_webauthn_validation_result(
                    False, "Invalid attestation certificate format"
                )

            public_key = attestation_cert.public_key()

            try:
                key_usage = attestation_cert.extensions.get_extension_for_oid(
                    x509.ExtensionOID.KEY_USAGE
                ).value
                if not key_usage.digital_signature:
                    return create_webauthn_validation_result(
                        False,
                        "Attestation certificate lacks digital signature capability",
                    )
            except x509.ExtensionNotFound:
                _logger.debug(
                    "Attestation certificate missing key usage extension (optional)"
                )

            if isinstance(public_key, ec.EllipticCurvePublicKey):
                supported_curves = ["secp256r1", "secp384r1", "secp521r1"]
                if public_key.curve.name not in supported_curves:
                    return create_webauthn_validation_result(
                        False,
                        f"Unsupported EC curve in attestation: {public_key.curve.name}",
                    )
            elif isinstance(public_key, rsa.RSAPublicKey):
                if public_key.key_size < 2048:
                    return create_webauthn_validation_result(
                        False,
                        f"RSA key too small: {public_key.key_size} bits (min 2048)",
                    )
            else:
                return create_webauthn_validation_result(
                    False, "Unsupported public key type in attestation certificate"
                )

            alg = att_stmt.get("alg")
            if not isinstance(alg, int):
                return create_webauthn_validation_result(
                    False, "Missing or invalid 'alg' in packed attStmt"
                )
            signature = att_stmt.get("sig")
            if not isinstance(signature, bytes) or not signature:
                return create_webauthn_validation_result(
                    False, "Missing or invalid 'sig' in packed attStmt"
                )
            signed_data = auth_data + client_data_hash

            try:
                await _verify_cose_signature_async(
                    public_key, signature, signed_data, alg
                )
            except InvalidSignature:
                _logger.critical(
                    "SECURITY ALERT: Packed attestation signature verification "
                    "FAILED — forged or tampered attestation"
                )
                return create_webauthn_validation_result(
                    False, "Packed attestation signature verification failed"
                )
            except ValueError as alg_err:
                return create_webauthn_validation_result(
                    False, f"Packed attestation: {alg_err}"
                )

            _logger.debug("Packed attestation signature verified")
            return create_webauthn_validation_result(
                True, "Packed attestation signature verified"
            )

        except Exception as e:
            _logger.error(f"Packed attestation verification error: {e}")
            return create_webauthn_validation_result(
                False, f"Packed attestation verification failed: {e}"
            )

    async def _verify_fido_u2f_attestation_signature(
        self, att_stmt: dict, auth_data: bytes, client_data_hash: bytes
    ) -> "ValidationResult":
        try:
            import cbor2
            from cryptography import x509
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric import ec

            x5c = att_stmt["x5c"]
            if not x5c or len(x5c) == 0:
                return create_webauthn_validation_result(
                    False, "Empty certificate chain in U2F attestation"
                )

            try:
                attestation_cert = x509.load_der_x509_certificate(x5c[0])
            except Exception as cert_error:
                _logger.warning(
                    f"Failed to parse U2F attestation certificate: {cert_error}"
                )
                return create_webauthn_validation_result(
                    False, "Invalid U2F attestation certificate format"
                )

            public_key = attestation_cert.public_key()

            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                return create_webauthn_validation_result(
                    False, "U2F attestation certificate must use EC key"
                )
            if public_key.curve.name != "secp256r1":
                return create_webauthn_validation_result(
                    False,
                    f"U2F attestation certificate must use P-256 curve, got {public_key.curve.name}",
                )

            signature = att_stmt.get("sig")
            if not isinstance(signature, bytes) or not signature:
                return create_webauthn_validation_result(
                    False, "Missing or invalid 'sig' in U2F attStmt"
                )

            if len(auth_data) < 37:
                return create_webauthn_validation_result(
                    False, "authData too short for U2F attestation"
                )
            rp_id_hash = auth_data[:32]
            flags = auth_data[32]
            if not flags & 0x40:
                return create_webauthn_validation_result(
                    False, "U2F attestation missing attested credential data (AT flag)"
                )
            if len(auth_data) < 37 + 18:
                return create_webauthn_validation_result(
                    False, "authData too short for attestedCredentialData"
                )
            cred_id_len = int.from_bytes(auth_data[53:55], "big")
            cred_start = 55
            cred_end = cred_start + cred_id_len
            if len(auth_data) < cred_end:
                return create_webauthn_validation_result(
                    False, "authData truncated in credentialId"
                )
            credential_id = auth_data[cred_start:cred_end]

            try:
                cose_key = cbor2.loads(auth_data[cred_end:])
            except Exception as cose_err:
                return create_webauthn_validation_result(
                    False, f"Invalid COSE key in attestedCredentialData: {cose_err}"
                )
            if not isinstance(cose_key, dict):
                return create_webauthn_validation_result(False, "COSE key is not a map")

            kty = cose_key.get(1)
            crv = cose_key.get(-1)
            x_coord = cose_key.get(-2)
            y_coord = cose_key.get(-3)
            if kty != 2 or crv != 1:
                return create_webauthn_validation_result(
                    False, "U2F attestation requires COSE EC2 P-256 key"
                )
            if (
                not isinstance(x_coord, bytes)
                or not isinstance(y_coord, bytes)
                or len(x_coord) != 32
                or len(y_coord) != 32
            ):
                return create_webauthn_validation_result(
                    False, "Invalid EC2 coordinates in COSE key"
                )
            signed_data = b"".join(
                (
                    b"\x00",
                    rp_id_hash,
                    client_data_hash,
                    credential_id,
                    b"\x04",
                    x_coord,
                    y_coord,
                )
            )

            try:
                await _verify_cose_signature_async(
                    public_key, signature, signed_data, _COSE_ES256
                )
            except InvalidSignature:
                _logger.critical(
                    "SECURITY ALERT: FIDO U2F attestation signature verification "
                    "FAILED — forged or tampered attestation"
                )
                return create_webauthn_validation_result(
                    False, "U2F attestation signature verification failed"
                )

            _logger.debug("FIDO U2F attestation signature verified")
            return create_webauthn_validation_result(
                True, "FIDO U2F attestation signature verified"
            )

        except Exception as e:
            _logger.error(f"U2F attestation verification error: {e}")
            return create_webauthn_validation_result(
                False, f"U2F attestation verification failed: {e}"
            )

    async def _verify_tpm_attestation_signature(
        self, att_stmt: dict, auth_data: bytes, client_data_hash: bytes
    ) -> "ValidationResult":
        try:
            from cryptography import x509
            from cryptography.exceptions import InvalidSignature

            if "ecdaaKeyId" in att_stmt:
                return create_webauthn_validation_result(
                    False, "TPM ECDAA attestation is not supported"
                )
            ver = att_stmt.get("ver")
            alg = att_stmt.get("alg")
            x5c = att_stmt.get("x5c")
            sig = att_stmt.get("sig")
            cert_info = att_stmt.get("certInfo")
            pub_area = att_stmt.get("pubArea")
            if ver != "2.0":
                return create_webauthn_validation_result(
                    False, f"TPM attestation requires ver=2.0, got {ver!r}"
                )
            if not isinstance(alg, int):
                return create_webauthn_validation_result(
                    False, "TPM attestation: missing/invalid 'alg'"
                )
            if not isinstance(x5c, list) or not x5c:
                return create_webauthn_validation_result(
                    False, "TPM attestation: empty x5c chain"
                )
            if not isinstance(sig, bytes) or not sig:
                return create_webauthn_validation_result(
                    False, "TPM attestation: missing 'sig'"
                )
            if not isinstance(cert_info, bytes) or not cert_info:
                return create_webauthn_validation_result(
                    False, "TPM attestation: missing 'certInfo'"
                )
            if not isinstance(pub_area, bytes) or not pub_area:
                return create_webauthn_validation_result(
                    False, "TPM attestation: missing 'pubArea'"
                )

            failure = _validate_tpm_attestation_data(
                pub_area, cert_info, alg, auth_data, client_data_hash
            )
            if failure is not None:
                return failure

            try:
                aik_cert = x509.load_der_x509_certificate(x5c[0])
            except Exception as cert_err:
                return create_webauthn_validation_result(
                    False, f"TPM AIK cert: parse failed: {cert_err}"
                )
            failure = _validate_tpm_aik_certificate(aik_cert)
            if failure is not None:
                return failure

            aik_public_key = aik_cert.public_key()
            try:
                await _verify_cose_signature_async(aik_public_key, sig, cert_info, alg)
            except InvalidSignature:
                _logger.critical(
                    "AP-P1-009: TPM attestation signature INVALID — "
                    "AIK did not sign certInfo"
                )
                return create_webauthn_validation_result(
                    False, "TPM attestation signature verification failed"
                )
            except ValueError as alg_err:
                return create_webauthn_validation_result(
                    False, f"TPM attestation: {alg_err}"
                )

            _logger.info("TPM attestation signature verified (W3C §8.3)")
            return create_webauthn_validation_result(
                True, "TPM attestation signature verified"
            )

        except Exception as e:
            _logger.error(f"TPM attestation verification error: {e}")
            return create_webauthn_validation_result(
                False, f"TPM attestation verification failed: {e}"
            )

    async def _extract_and_validate_public_key(
        self, attestation_object: str
    ) -> "ValidationResult":
        try:
            result = await extract_public_key_from_attestation(
                attestation_object, self.rp_id
            )
            if not result:
                return create_webauthn_validation_result(
                    False, "Failed to extract public key"
                )

            public_key_der, algorithm = result

            if len(public_key_der) < 32:
                return create_webauthn_validation_result(False, "Public key too short")

            supported_algorithms = [
                _COSE_ES256,
                _COSE_EDDSA,
                _COSE_ES384,
                _COSE_ES512,
                _COSE_RS256,
            ]
            if algorithm not in supported_algorithms:
                return create_webauthn_validation_result(
                    False, f"Unsupported algorithm: {algorithm}"
                )

            result = create_webauthn_validation_result(True)
            result.data["public_key"] = public_key_der
            result.data["algorithm"] = algorithm
            return result

        except Exception as e:
            _logger.error(f"Public key extraction and validation error: {e}")
            return create_webauthn_validation_result(
                False, f"Public key validation error: {e}"
            )

    async def _validate_origin(self, origin: str) -> bool:
        try:
            allowed_origins = (
                getattr(get_config().security, "WEBAUTHN_ALLOWED_ORIGINS", []) or []
            )

            if not allowed_origins:
                _logger.error(
                    "WebAuthn _validate_origin: WEBAUTHN_ALLOWED_ORIGINS is "
                    "empty — refusing origin check (audit 03 F5.12). "
                    "Populate the allowed-origins config to enable passkeys."
                )
                return False

            from urllib.parse import urlparse

            parsed = urlparse(origin)
            if get_config().is_production and parsed.scheme != "https":
                _logger.warning(f"Origin {origin} rejected: not HTTPS in production")
                return False

            if origin in allowed_origins:
                _logger.debug(f"Origin {origin} exact-matched allowed list")
                return True

            _logger.warning(
                f"Origin {origin!r} not in allowed origins list "
                f"(strict exact-match)"
            )
            return False

        except Exception as e:
            _logger.error(f"Origin validation error: {e}")
            return False

    def _validate_challenge_format(self, challenge: str) -> bool:
        try:
            challenge_bytes = base64.urlsafe_b64decode(challenge + "==")

            if len(challenge_bytes) < 16:
                return False

            return True

        except Exception:
            return False

    def _validate_token_binding(self, token_binding: dict) -> bool:
        try:
            status = token_binding.get("status")
            if status not in ["present", "supported", "not-supported"]:
                return False

            return True

        except Exception:
            return False

    async def _verify_user_handle(
        self, user_handle_b64: str, username: str, user_data: dict | None
    ) -> None:
        try:
            user_handle_bytes = base64.urlsafe_b64decode(user_handle_b64 + "==")
        except Exception as e:
            _logger.warning(f"userHandle decode warning for {username}: {e}")
            return

        user_uuid = user_data.get("uuid") if user_data else None
        candidates: list[bytes] = []
        if user_uuid:
            candidates.append(hashlib.sha256(user_uuid.encode()).digest()[:32])
        candidates.append(hashlib.sha256(username.encode()).digest()[:32])

        for idx, expected in enumerate(candidates):
            if secrets.compare_digest(user_handle_bytes, expected):
                if user_uuid and idx > 0:
                    _logger.info(
                        f"userHandle verified using legacy username for user "
                        f"{username} - consider re-registering passkey"
                    )
                return

        _logger.critical(
            "SECURITY: userHandle mismatch for user %s — UUID %r vs %r and "
            "username both rejected. Authentication aborted (W3C §7.2 Step 6).",
            username,
            user_uuid,
            user_handle_b64,
        )
        try:
            await audit_logger.log_security_event(
                event_type="webauthn_userhandle_mismatch",
                username=username,
                details={"reason": "user_id drift or credential confusion"},
                severity="critical",
            )
        except Exception as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        raise WebAuthnError("Authentication failed")

    async def _log_failed_registration(self, username: str, reason: str):
        try:
            await audit_logger.log_security_event(
                event_type="webauthn_registration_failed",
                username=username,
                details={"reason": reason},
                severity="high",
            )
        except Exception as e:
            _logger.error(f"Failed to log registration failure: {e}")

    async def _mark_challenge_as_used(self, challenge: str, ttl: int | None = None):
        if not challenge:
            return

        try:
            used_key = f"webauthn_used_challenge:{challenge}"
            timeout = ttl or get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT

            if not await db.set_nx(used_key, "1", expire=timeout):
                _logger.warning(f"Attempted to reuse challenge: {challenge[:16]}...")
                raise WebAuthnError("Challenge has already been used")
            _logger.debug(f"Marked challenge as used: {challenge[:16]}...")

        except WebAuthnError:
            raise
        except Exception as e:
            _logger.error(f"Failed to mark challenge as used: {e}")
            raise WebAuthnError("Failed to process challenge")


from api.infrastructure.validation.core.base import ValidationResult

webauthn_manager = WebAuthnManager()
