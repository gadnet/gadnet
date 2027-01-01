from __future__ import annotations

from enum import Enum
from pathlib import Path
from stat import S_ISREG

from ..core.config import get_config


class SignatureAlgorithm(str, Enum):

    CLASSICAL = "classical"
    PQ = "pq"
    DUAL = "dual"


class ClassicalKeyAlgo(str, Enum):

    EC_P256 = "ec-p256"
    EC_P384 = "ec-p384"
    RSA_2048 = "rsa-2048"
    RSA_4096 = "rsa-4096"


def parse_signature_algorithm(value: str | None) -> SignatureAlgorithm:
    if not value:
        return SignatureAlgorithm.CLASSICAL
    try:
        return SignatureAlgorithm(value.strip().lower())
    except ValueError as exc:
        raise ValueError(
            f"Unknown signature algorithm: {value!r} " f"(allowed: classical, pq, dual)"
        ) from exc


def parse_classical_key_algo(value: str | None) -> ClassicalKeyAlgo:
    if not value:
        configured = (get_config().security.SERVER_KEY_ALGO or "EC-P384").lower()
        try:
            return ClassicalKeyAlgo(configured)
        except ValueError:
            return ClassicalKeyAlgo.EC_P384
    try:
        return ClassicalKeyAlgo(value.strip().lower())
    except ValueError as exc:
        raise ValueError(
            f"Unknown classical key algorithm: {value!r} "
            f"(allowed: ec-p256, ec-p384, rsa-2048, rsa-4096)"
        ) from exc


def default_classical_key_algo() -> ClassicalKeyAlgo:
    return parse_classical_key_algo(None)


def pq_supported() -> bool:
    return pq_supported_reason() is None


def pq_supported_reason() -> str | None:
    sec = get_config().security

    if not getattr(sec, "CA_PQ_ENABLED", False):
        return "ca_pq_disabled"

    try:
        from .openssl_cli import is_openssl_cli_pqc_available
    except ImportError:
        return "openssl_cli_module_unavailable"

    if not is_openssl_cli_pqc_available():
        return "openssl_cli_lacks_mldsa65"

    intermediate_path = getattr(sec, "CA_PQ_INTERMEDIATE_CERT_PATH", None)
    if not intermediate_path:
        return "pq_intermediate_not_provisioned"

    try:
        mode = Path(intermediate_path).stat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        return "pq_intermediate_not_provisioned"
    except OSError:
        return "pq_intermediate_unavailable"
    return None if S_ISREG(mode) else "pq_intermediate_not_provisioned"
