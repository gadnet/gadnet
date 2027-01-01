from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.certificates.algorithms import (
    ClassicalKeyAlgo,
    SignatureAlgorithm,
)
from api.certificates.issuer import IssueLeafRequest, issue_leaf


def _classical_payload(success: bool = True) -> dict:
    if success:
        return {
            "success": True,
            "certificate": "-----BEGIN CERTIFICATE-----\nCLASSICAL\n-----END CERTIFICATE-----\n",
            "private_key": "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n",
            "serial_number": 12345,
            "common_name": "nas.lan",
            "expiry_date": "2027-01-01T00:00:00+00:00",
        }
    return {"success": False, "errors": ["classical issuance failed"]}


def _pq_payload(success: bool = True) -> dict:
    if success:
        return {
            "success": True,
            "certificate": "-----BEGIN CERTIFICATE-----\nPQ\n-----END CERTIFICATE-----\n",
            "private_key": "-----BEGIN PRIVATE KEY-----\nPQKEY\n-----END PRIVATE KEY-----\n",
            "common_name": "nas.lan",
            "expiry_date": "2027-01-01T00:00:00+00:00",
            "signature_algorithm": "ml-dsa-65",
        }
    return {"success": False, "errors": ["pq issuance failed"]}


@pytest.mark.asyncio
async def test_dispatcher_classical_path_only_calls_classical():
    ca = MagicMock()
    ca.generate_server_certificate = AsyncMock(return_value=_classical_payload(True))
    ca.issue_pq_leaf_for_domain = AsyncMock(return_value=_pq_payload(True))

    req = IssueLeafRequest(
        common_name="nas.lan",
        san_ips=["192.168.1.10"],
        signature_algorithm=SignatureAlgorithm.CLASSICAL,
        classical_key_algo=ClassicalKeyAlgo.EC_P384,
    )

    with patch("api.certificates.internal_ca.get_internal_ca_manager", return_value=ca):
        result = await issue_leaf(req)

    assert result.success is True
    assert result.signature_algorithm is SignatureAlgorithm.CLASSICAL
    assert "CLASSICAL" in (result.classical_cert_pem or "")
    assert result.pq_cert_pem is None
    ca.generate_server_certificate.assert_awaited_once()
    ca.issue_pq_leaf_for_domain.assert_not_called()


@pytest.mark.asyncio
async def test_dispatcher_pq_path_blocked_when_capability_false():
    ca = MagicMock()
    ca.issue_pq_leaf_for_domain = AsyncMock(return_value=_pq_payload(True))

    req = IssueLeafRequest(
        common_name="nas.lan",
        signature_algorithm=SignatureAlgorithm.PQ,
    )

    with patch("api.certificates.issuer.pq_supported", return_value=False), patch(
        "api.certificates.issuer.pq_supported_reason",
        return_value="ca_pq_disabled",
    ):
        result = await issue_leaf(req)

    assert result.success is False
    assert "PQ chain unavailable" in result.errors[0]
    ca.issue_pq_leaf_for_domain.assert_not_called()


@pytest.mark.asyncio
async def test_dispatcher_pq_path_calls_pq_only_when_capable():
    ca = MagicMock()
    ca.generate_server_certificate = AsyncMock(return_value=_classical_payload(True))
    ca.issue_pq_leaf_for_domain = AsyncMock(return_value=_pq_payload(True))

    req = IssueLeafRequest(
        common_name="nas.lan",
        signature_algorithm=SignatureAlgorithm.PQ,
    )

    with patch("api.certificates.issuer.pq_supported", return_value=True), patch(
        "api.certificates.internal_ca.get_internal_ca_manager", return_value=ca
    ):
        result = await issue_leaf(req)

    assert result.success is True
    assert result.signature_algorithm is SignatureAlgorithm.PQ
    assert "PQ" in (result.pq_cert_pem or "")
    assert result.classical_cert_pem is None
    ca.issue_pq_leaf_for_domain.assert_awaited_once()
    ca.generate_server_certificate.assert_not_called()


@pytest.mark.asyncio
async def test_dispatcher_dual_calls_both_and_returns_both():
    ca = MagicMock()
    ca.generate_server_certificate = AsyncMock(return_value=_classical_payload(True))
    ca.issue_pq_leaf_for_domain = AsyncMock(return_value=_pq_payload(True))

    req = IssueLeafRequest(
        common_name="nas.lan",
        signature_algorithm=SignatureAlgorithm.DUAL,
    )

    with patch("api.certificates.issuer.pq_supported", return_value=True), patch(
        "api.certificates.internal_ca.get_internal_ca_manager", return_value=ca
    ):
        result = await issue_leaf(req)

    assert result.success is True
    assert result.signature_algorithm is SignatureAlgorithm.DUAL
    assert "CLASSICAL" in (result.classical_cert_pem or "")
    assert "PQ" in (result.pq_cert_pem or "")
    ca.generate_server_certificate.assert_awaited_once()
    ca.issue_pq_leaf_for_domain.assert_awaited_once()


@pytest.mark.asyncio
async def test_dispatcher_dual_rollback_when_pq_fails():
    ca = MagicMock()
    ca.revoke_certificate = AsyncMock(
        return_value={"success": True, "enforcement_pending": False}
    )
    ca.get_certificate_by_serial = AsyncMock(return_value={"status": "revoked"})
    ca.generate_crl = AsyncMock(return_value={"success": True})
    ca.generate_server_certificate = AsyncMock(return_value=_classical_payload(True))
    ca.issue_pq_leaf_for_domain = AsyncMock(return_value=_pq_payload(False))

    req = IssueLeafRequest(
        common_name="nas.lan",
        signature_algorithm=SignatureAlgorithm.DUAL,
    )

    with patch("api.certificates.issuer.pq_supported", return_value=True), patch(
        "api.certificates.internal_ca.get_internal_ca_manager", return_value=ca
    ):
        result = await issue_leaf(req)

    assert result.success is False
    assert "rolled back" in result.errors[0].lower()
    assert any("pq" in e.lower() for e in result.errors)
    ca.generate_server_certificate.assert_awaited_once()
    ca.issue_pq_leaf_for_domain.assert_awaited_once()
    ca.revoke_certificate.assert_awaited_once_with(
        12345, reason="cessation_of_operation", actor="system"
    )
    ca.generate_crl.assert_awaited_once_with("intermediate")
    assert result.classical_serial_number == "12345"


@pytest.mark.asyncio
async def test_dispatcher_classical_failure_short_circuits_without_pq():
    ca = MagicMock()
    ca.generate_server_certificate = AsyncMock(return_value=_classical_payload(False))
    ca.issue_pq_leaf_for_domain = AsyncMock(return_value=_pq_payload(True))

    req = IssueLeafRequest(
        common_name="nas.lan",
        signature_algorithm=SignatureAlgorithm.DUAL,
    )

    with patch("api.certificates.issuer.pq_supported", return_value=True), patch(
        "api.certificates.internal_ca.get_internal_ca_manager", return_value=ca
    ):
        result = await issue_leaf(req)

    assert result.success is False
    assert "classical issuance failed" in result.errors[0]
    ca.issue_pq_leaf_for_domain.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["revocation", "ledger", "crl", "revoke_exception"])
async def test_dispatcher_partial_rollback_never_confirms_missing_ack(failure):
    ca = MagicMock()
    ca.generate_server_certificate = AsyncMock(return_value=_classical_payload())
    ca.issue_pq_leaf_for_domain = AsyncMock(return_value=_pq_payload(False))
    ca.revoke_certificate = AsyncMock(
        return_value={"success": True, "enforcement_pending": False}
    )
    ca.get_certificate_by_serial = AsyncMock(return_value={"status": "revoked"})
    ca.generate_crl = AsyncMock(return_value={"success": True})
    if failure == "revocation":
        ca.revoke_certificate.return_value["enforcement_pending"] = True
    elif failure == "ledger":
        ca.get_certificate_by_serial.return_value = {"status": "active"}
    elif failure == "crl":
        ca.generate_crl.return_value = {"success": False}
    else:
        ca.revoke_certificate.side_effect = OSError("ledger unavailable")
    with patch("api.certificates.issuer.pq_supported", return_value=True), patch(
        "api.certificates.internal_ca.get_internal_ca_manager", return_value=ca
    ):
        result = await issue_leaf(
            IssueLeafRequest(
                common_name="nas.lan", signature_algorithm=SignatureAlgorithm.DUAL
            )
        )
    assert not result.success
    assert "unconfirmed" in result.errors[0]
    assert result.classical_serial_number == "12345"
    ca.generate_crl.assert_awaited_once_with("intermediate")
