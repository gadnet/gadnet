#!/usr/bin/env python3

from ...core.exceptions import WebAuthnError

from ..schemas import (
    WebAuthnAuthenticationResponse,
    WebAuthnRegistrationResponse,
)
from .atomic import (
    atomic_update_with_retry,
)
from .crypto import (
    convert_cose_to_der,
    extract_public_key_from_attestation,
)
from .manager import (
    WebAuthnManager,
    webauthn_manager,
)
from .utils import (
    apply_backward_compatibility,
    create_webauthn_validation_result,
    safe_json_loads,
)

__all__ = [
    "WebAuthnManager",
    "webauthn_manager",
    "atomic_update_with_retry",
    "extract_public_key_from_attestation",
    "convert_cose_to_der",
    "safe_json_loads",
    "apply_backward_compatibility",
    "create_webauthn_validation_result",
    "WebAuthnError",
    "WebAuthnRegistrationResponse",
    "WebAuthnAuthenticationResponse",
]
