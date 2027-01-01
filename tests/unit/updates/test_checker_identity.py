from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.updates import checker


@pytest.mark.asyncio
async def test_identity_is_ensured_with_a_ca_manager() -> None:
    issue = AsyncMock(return_value={"action": "unchanged", "warnings": []})
    with (
        patch("api.certificates.device_identity.ensure_device_identity", issue),
        patch("api.certificates.internal_ca.InternalCAManager") as manager,
    ):
        await checker._ensure_device_identity()

    manager.assert_called_once_with()
    issue.assert_awaited_once_with(manager.return_value)


@pytest.mark.asyncio
async def test_a_failing_issuer_never_fails_the_check(caplog) -> None:
    issue = AsyncMock(side_effect=OSError("intermediate CA unreadable"))
    with (
        patch("api.certificates.device_identity.ensure_device_identity", issue),
        patch("api.certificates.internal_ca.InternalCAManager"),
    ):
        await checker._ensure_device_identity()

    assert "could not be checked" in caplog.text


@pytest.mark.asyncio
async def test_issuer_warnings_reach_the_log(caplog) -> None:
    issue = AsyncMock(
        return_value={
            "action": "skipped",
            "warnings": [
                "fleet attestation key /etc/gadnet/fleet-attestation.key unavailable"
            ],
        }
    )
    with (
        patch("api.certificates.device_identity.ensure_device_identity", issue),
        patch("api.certificates.internal_ca.InternalCAManager"),
    ):
        await checker._ensure_device_identity()

    assert "fleet-attestation.key unavailable" in caplog.text


@pytest.mark.asyncio
async def test_check_ensures_identity_before_building_the_client(
    tmp_path, monkeypatch
) -> None:
    order: list[str] = []

    cfg = SimpleNamespace(
        updates=SimpleNamespace(
            ENABLED=True,
            STAGING_DIR=str(tmp_path),
            SBOM_PATH=str(tmp_path / "inventory.json"),
            MANIFEST_URL="https://updates.example.invalid/v1/manifest.json",
            PUBKEY_PATH=str(tmp_path / "pub.pem"),
            ALLOW_PRIVATE_MIRROR=False,
            DEVICE_CERT_PATH=str(tmp_path / "device-identity.pem"),
            DEVICE_KEY_PATH=str(tmp_path / "device-identity.key"),
            CHANNEL="stable",
            AUTO_SECURITY=True,
            AUTO_FEATURE=False,
            NOTIFY_PUSH=False,
            MANIFEST_MAX_AGE_DAYS=90,
            KEYSET_DIR=str(tmp_path / "keyset"),
            KEYSET_ENABLED=False,
            KEYSET_FILENAME="keyset.json",
            KEYSET_MAX_KEYS=4,
            KEYSET_ALLOW_RESCUE=False,
        )
    )

    async def fake_ensure() -> None:
        order.append("identity")

    class FakeClient:
        def __init__(self, **kwargs) -> None:  # noqa: ANN003
            order.append("client")

        async def __aenter__(self) -> FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        def set_trust_store(self, store: object) -> None:
            return None

        async def fetch_manifest(self):  # noqa: ANN202
            from api.updates.models import Manifest

            return Manifest.model_validate(
                {
                    "schema": 1,
                    "generated": datetime.now(UTC).isoformat(),
                    "channel": "stable",
                    "releases": [],
                }
            )

        async def fetch_cve_report(self, version: str):  # noqa: ANN202
            raise checker.UpdateFetchError("no report in this test")

        async def fetch_sbom(self, version: str):  # noqa: ANN202
            raise checker.UpdateFetchError("no inventory in this test")

    monkeypatch.setattr(checker, "get_config", lambda: cfg)
    monkeypatch.setattr(checker, "_ensure_device_identity", fake_ensure)
    monkeypatch.setattr(checker, "UpdateClient", FakeClient)
    monkeypatch.setattr(checker, "_installed_version", lambda: "2.0.0")
    monkeypatch.setattr(checker, "local_requirements_digest", lambda: None)
    monkeypatch.setattr(checker, "_audit", AsyncMock())
    monkeypatch.setattr(checker, "_broadcast", AsyncMock())
    monkeypatch.setattr(checker, "_notify", AsyncMock())

    summary = await checker.run_update_check(triggered_by="test")

    assert order == ["identity", "client"]
    assert summary == "Already up to date."
