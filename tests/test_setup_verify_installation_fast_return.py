#!/usr/bin/env python3

import re
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from api.registration.certificate._helpers.vlan_transition import (
    build_admin_migration_descriptor,
    execute_vlan_transition_side_effects,
)

_API = Path(__file__).resolve().parents[1] / "router/api"


class TestAdminMigrationDescriptor:
    pytestmark = pytest.mark.asyncio

    async def test_descriptor_is_informational_admin_migration(self):
        desc = await build_admin_migration_descriptor("CERT-VERIFY")

        assert desc["required"] is False
        assert desc["admin_migration_pending"] is True
        assert desc["target_zone"] == "admin"
        for key in ("target_ssid", "setup_ssid", "admin_hostname", "target_subnet"):
            assert desc.get(key)

    async def test_descriptor_includes_admin_ip_range_when_zone_present(self):
        fake_zone = {
            "flat_mode_ip_start": "192.168.1.2",
            "flat_mode_ip_end": "192.168.1.10",
        }
        with patch("api.network.zones.manager.zone_manager") as zm:
            zm.zones = {"admin": fake_zone}
            desc = await build_admin_migration_descriptor("CERT-VERIFY")

        assert desc.get("admin_ip_range") == "192.168.1.2-192.168.1.10"

    async def test_descriptor_omits_range_when_zone_missing(self):
        with patch("api.network.zones.manager.zone_manager") as zm:
            zm.zones = {}
            desc = await build_admin_migration_descriptor("CERT-VERIFY")

        assert "admin_ip_range" not in desc
        assert desc["admin_migration_pending"] is True


class TestVlanSideEffectsGuard:
    pytestmark = pytest.mark.asyncio

    @pytest.mark.parametrize(
        "client_ip,reserved_ip",
        [
            ("192.168.1.76", None),
            ("192.168.1.2", "192.168.1.2"),
        ],
    )
    async def test_noop_does_not_touch_system(self, client_ip, reserved_ip):
        with patch(
            "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command",
            new_callable=AsyncMock,
        ) as run_cmd:
            await execute_vlan_transition_side_effects(
                client_ip, reserved_ip, "CERT-VERIFY"
            )
        run_cmd.assert_not_called()


class TestFastReturnSourceInvariants:
    def test_verify_installation_defers_provisioning_to_background(self):
        src = (_API / "registration/certificate/verification_routes.py").read_text(
            encoding="utf-8"
        )

        assert "response.background = BackgroundTask(" in src
        assert "_run_admin_provisioning" in src
        assert (
            "zone_assigner.assign_admin_device(" in src
        )

        handler_start = src.index("async def verify_certificate_installation(")
        helper_start = src.index("async def _run_admin_provisioning(")
        handler_body = src[handler_start:]
        assert "assign_admin_device" not in handler_body, (
            "assign_admin_device must be deferred to the background task, "
            "not awaited inside verify_certificate_installation"
        )
        helper_body = (
            src[helper_start:handler_start]
            if helper_start < handler_start
            else src[helper_start:]
        )
        assert "assign_admin_device" in helper_body

    def test_verify_installation_sets_cookie_before_returning(self):
        src = (_API / "registration/certificate/verification_routes.py").read_text(
            encoding="utf-8"
        )
        assert "set_auth_cookie(response, jwt_tokens)" in src

    def test_direct_passkey_uses_domain_scoped_cookie_helper(self):
        src = (_API / "registration/certificate/webauthn_routes.py").read_text(
            encoding="utf-8"
        )
        assert re.search(r"set_auth_cookie\(\w+, tokens\)", src)
        assert "is_secure" not in src

    def test_api_me_uses_cookie_aware_dependency(self):
        src = (_API / "auth/endpoints.py").read_text(encoding="utf-8")
        assert "Depends(get_current_user_with_cookie_support)" in src


class TestSetupProofFollowsCurrentAddress:

    pytestmark = pytest.mark.asyncio

    async def test_proof_is_written_under_the_current_ip(self):
        from api.registration.certificate import verification_routes as vr

        verification_data = {
            "username": "admin",
            "user_uuid": "365fe319-0755-48f2-951b-347e3c97d910",
            "client_ip": "192.168.1.55",
            "verified_at": "2026-09-21T08:46:00+00:00",
        }
        with patch.object(vr, "db") as db:
            db.set = AsyncMock()
            ok = await vr._refresh_setup_proof(
                client_ip="192.168.1.3",
                verification_data=verification_data,
                device_uuid="45e927e6-8c87-47",
            )

        assert ok is True
        db.set.assert_awaited_once()
        key, proof = db.set.await_args.args
        assert key == "setup_verified_key:192.168.1.3"
        assert proof["username"] == "admin"
        assert proof["client_ip"] == "192.168.1.3"
        assert proof["device_uuid"] == "45e927e6-8c87-47"
        assert db.set.await_args.kwargs["expire"] == vr._SETUP_PROOF_TTL_SECONDS

    async def test_failed_write_does_not_raise(self):
        from api.registration.certificate import verification_routes as vr

        with patch.object(vr, "db") as db:
            db.set = AsyncMock(side_effect=ConnectionError("redis down"))
            ok = await vr._refresh_setup_proof(
                client_ip="192.168.1.3",
                verification_data={"username": "admin"},
                device_uuid="45e927e6",
            )

        assert ok is False
