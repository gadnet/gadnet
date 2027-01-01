#!/usr/bin/env python3

import base64
import hashlib
import json
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger


def safe_json_loads(data: str, max_depth: int = 100) -> dict:
    try:
        result = json.loads(data)
    except RecursionError as e:
        raise ValueError(f"JSON nesting too deep (exceeds Python recursion limit): {e}")
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON: {e}")

    def check_depth(obj, depth=0):
        try:
            if depth > max_depth:
                raise ValueError(f"JSON depth exceeds limit: {depth} > {max_depth}")

            if isinstance(obj, dict):
                for value in obj.values():
                    check_depth(value, depth + 1)
            elif isinstance(obj, list):
                for item in obj:
                    check_depth(item, depth + 1)
        except MemoryError as e:
            raise ValueError(
                f"JSON structure too large to validate (memory exhausted): {e}"
            )

    try:
        check_depth(result)
    except MemoryError as e:
        raise ValueError(f"JSON structure requires too much memory: {e}")

    return result


def detect_credential_algorithm(credential_dict: dict[str, Any]) -> int:
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

        public_key_der = base64.b64decode(credential_dict["public_key"])
        public_key_obj = serialization.load_der_public_key(public_key_der)

        if isinstance(public_key_obj, ec.EllipticCurvePublicKey):
            curve_name = public_key_obj.curve.name
            algorithm_map = {
                "secp256r1": -7,
                "secp384r1": -35,
                "secp521r1": -36,
            }
            detected = algorithm_map.get(curve_name, -7)
            get_module_logger(__name__).debug(
                f"Auto-detected algorithm {detected} from EC curve {curve_name}"
            )
            return detected

        if isinstance(public_key_obj, ed25519.Ed25519PublicKey):
            get_module_logger(__name__).debug(
                "Auto-detected EdDSA (-8) from Ed25519 key"
            )
            return -8

        if isinstance(public_key_obj, rsa.RSAPublicKey):
            get_module_logger(__name__).debug(
                "Auto-detected RS256 algorithm from RSA key"
            )
            return -257

        get_module_logger(__name__).warning(
            "Unknown public key type, defaulting to ES256"
        )
        return -7

    except Exception as e:
        get_module_logger(__name__).error(
            f"Algorithm auto-detection failed: {e}, defaulting to ES256"
        )
        return -7


def ensure_integrity_hashes(credential_dict: dict[str, Any]) -> dict[str, Any]:
    if "algorithm_hash" not in credential_dict:
        if "algorithm" in credential_dict:
            credential_dict["algorithm_hash"] = hashlib.sha256(
                str(credential_dict["algorithm"]).encode()
            ).hexdigest()
            get_module_logger(__name__).debug(
                "Generated algorithm_hash for backward compatibility"
            )

    if "public_key_hash" not in credential_dict:
        if "public_key" in credential_dict:
            credential_dict["public_key_hash"] = hashlib.sha256(
                base64.b64decode(credential_dict["public_key"])
            ).hexdigest()
            get_module_logger(__name__).debug(
                "Generated public_key_hash for backward compatibility"
            )

    return credential_dict


def apply_backward_compatibility(credential_dict: dict[str, Any]) -> dict[str, Any]:
    if "algorithm" not in credential_dict:
        credential_dict["algorithm"] = detect_credential_algorithm(credential_dict)
        get_module_logger(__name__).info(
            f"Applied backward compatibility: detected algorithm {credential_dict['algorithm']}"
        )

    credential_dict = ensure_integrity_hashes(credential_dict)

    return credential_dict


def create_webauthn_validation_result(
    is_valid: bool, error: str = "", data: dict[str, Any] | None = None
):
    from ...infrastructure.validation.core.base import ValidationResult

    result = ValidationResult(is_valid=is_valid)
    if error and not is_valid:
        result.add_error(error)
    if data:
        result.data.update(data)
    return result


CEREMONY_COOKIE_NAME = "gadnet_webauthn_ceremony"


def hash_ceremony_binding(binding: str) -> str:
    return hashlib.sha256(binding.encode("utf-8")).hexdigest()


def new_ceremony_binding() -> str:
    import secrets

    return secrets.token_urlsafe(32)


def set_ceremony_cookie(response: Any, value: str, max_age: int | None = None) -> None:
    from ...core.config import get_config

    config = get_config()
    secure = True
    if config.debug_mode:
        secure = not getattr(config, "allow_insecure_cookies", False)
    response.set_cookie(
        key=CEREMONY_COOKIE_NAME,
        value=value,
        max_age=max_age or config.security.WEBAUTHN_CHALLENGE_TIMEOUT,
        httponly=True,
        secure=secure,
        samesite="strict",
        domain=config.security.COOKIE_DOMAIN,
        path="/",
    )


def issue_ceremony_cookie(response: Any) -> str:
    value = new_ceremony_binding()
    set_ceremony_cookie(response, value)
    return value


def read_ceremony_cookie(request: Any) -> str | None:
    value = request.cookies.get(CEREMONY_COOKIE_NAME)
    return value or None
