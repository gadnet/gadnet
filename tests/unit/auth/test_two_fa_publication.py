from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.services.two_fa_manager import TwoFAManager


@pytest.mark.parametrize("ack", [False, None, 1, "ok", True])
async def test_second_factor_service_propagates_publication_result(ack):
    binding = SimpleNamespace(mark_2fa_verified=AsyncMock(return_value=ack))
    emit = AsyncMock()
    with (
        patch("api.certificates.network.cert_ip_binding_manager", binding),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            emit,
        ),
    ):
        result = await TwoFAManager().mark_2fa_verified(
            "SERIAL", "pin", "192.168.5.10", "cert"
        )
    assert result is (ack is True)
    binding.mark_2fa_verified.assert_awaited_once_with("SERIAL", "pin", "cert")
    assert emit.await_count == (2 if ack is True else 0)
