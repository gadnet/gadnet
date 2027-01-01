from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from starlette.requests import Request

MAC = "aa:bb:cc:dd:ee:ff"
IP = "192.168.20.31"


def _request(body: dict | None = None, client_ip: str = IP) -> Request:
    raw = json.dumps(body or {}).encode()

    async def receive():
        return {"type": "http.request", "body": raw, "more_body": False}

    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/",
            "headers": [(b"content-type", b"application/json")],
            "client": (client_ip, 1234),
        },
        receive,
    )


async def test_arp_snapshot_is_read_without_unknown_kwargs():
    from api.network.utilities import get_mac_from_ip

    get = AsyncMock(return_value={"entries": {IP: {"mac": MAC.upper()}}})
    with patch("api.core.database.db.get", get):
        assert await get_mac_from_ip(IP, allow_subprocess=False) == MAC
    get.assert_awaited_once_with("snapshot:arp")


async def test_certificate_request_auto_detects_mac_from_the_caller_address():
    from api.auth.models import User
    from api.routes import provisioning as routes

    user = User(
        username="kid",
        full_name="Kid",
        uuid="kid-id",
        email="kid@gadnet.local",
        hashed_password="",
        roles=["user"],
    )
    body = routes.CertificateRequest(device_mac="auto-detect", csr_pem="csr")
    issue = AsyncMock(
        return_value={
            "success": True,
            "token": "t",
            "common_name": "kid@aabbccddeeff",
            "certificate": "pem",
        }
    )
    resolve = AsyncMock(return_value=MAC)
    with (
        patch.object(routes, "get_mac_from_ip", resolve),
        patch.object(
            routes.db, "get", AsyncMock(return_value={"owner_uuid": "kid-id"})
        ),
        patch.object(routes.provisioning_manager, "issue_device_certificate", issue),
        patch.object(routes, "_audit", AsyncMock()),
    ):
        assert (await routes.request_certificate(_request(), body, user)).success
    resolve.assert_awaited_once_with(IP)
    assert issue.await_args.kwargs["device_mac"] == MAC


async def test_network_status_reads_zone_models_not_dicts():
    from api.admin.routes import health
    from api.network.zones.models import NetworkZone

    zone = NetworkZone.model_construct(zone_id="trusted", zone_name="Trusted")
    with (
        patch.object(health.zone_manager, "list_zones", AsyncMock(return_value=[zone])),
        patch(
            "api.admin.pwa.get_device_stats_panel",
            AsyncMock(
                return_value={"total_devices": 2, "devices_by_zone": {"trusted": 2}}
            ),
        ),
        patch(
            "api.admin.pwa.get_panel_or_placeholder", AsyncMock(return_value="online")
        ),
    ):
        result = await health.get_network_status.__wrapped__(current_user=None)
    assert result["zones"]["trusted"] == {
        "name": "Trusted",
        "device_count": 2,
        "status": "active",
    }


async def test_lock_screen_pin_goes_through_the_certificate_pin_validator():
    from api.auth import endpoints
    from api.auth.services.pin_validator import PINValidationResult

    request = _request({"pin": "123456"})
    request.state.auth_method = "certificate"
    request.state.cert_serial = "ABC123"
    validate = AsyncMock(return_value=PINValidationResult(is_valid=True))
    with (
        patch.object(endpoints, "limiter", None),
        patch.object(endpoints, "security_manager", None),
        patch(
            "api.auth.dependencies.get_current_user_from_request",
            AsyncMock(return_value=SimpleNamespace(username="admin")),
        ),
        patch(
            "api.auth.services.pin_validator.pin_validator.validate_certificate_pin",
            validate,
        ),
    ):
        response = await endpoints.unlock_screen(request)
    assert response.status_code == 200
    assert json.loads(response.body)["success"] is True
    args = validate.await_args
    assert args.args[:2] == ("ABC123", "123456")
    assert args.kwargs["identifier_type"] == "cert"


async def test_lock_screen_wrong_pin_reports_the_validator_message():
    from api.auth import endpoints
    from api.auth.services.pin_validator import PINValidationResult

    request = _request({"pin": "000000"})
    request.state.auth_method = "certificate"
    request.state.cert_serial = "ABC123"
    refused = PINValidationResult(is_valid=False, error_message="Invalid PIN (2/10)")
    with (
        patch.object(endpoints, "limiter", None),
        patch.object(endpoints, "security_manager", None),
        patch(
            "api.auth.dependencies.get_current_user_from_request",
            AsyncMock(return_value=SimpleNamespace(username="admin")),
        ),
        patch(
            "api.auth.services.pin_validator.pin_validator.validate_certificate_pin",
            AsyncMock(return_value=refused),
        ),
    ):
        response = await endpoints.unlock_screen(request)
    assert response.status_code == 401
    assert json.loads(response.body)["message"] == "Invalid PIN (2/10)"


async def test_wizard_passkey_verify_step_gets_authentication_options():
    from api.registration.certificate import verification_routes as vr

    body = vr.AssertionOptionsRequest(
        device_uuid="dev-1", setup_id="s" * 24, session_token="t" * 40
    )
    options = {"challenge": "c", "allowCredentials": []}
    generate = AsyncMock(return_value=options)
    user_row = {
        "username": "admin",
        "full_name": "Admin",
        "email": "admin@gadnet.local",
        "hashed_password": "",
        "roles": ["admin"],
    }
    with (
        patch(
            "api.auth.services.session_validator.session_validator.validate_for_webauthn",
            AsyncMock(return_value=SimpleNamespace(is_valid=True)),
        ),
        patch.object(vr.db, "get", AsyncMock(return_value={"admin_username": "admin"})),
        patch.object(vr.db, "get_user_safe", AsyncMock(return_value=user_row)),
        patch(
            "api.auth.webauthn.WebAuthnManager.generate_authentication_options",
            generate,
        ),
    ):
        response = await vr.get_verify_assertion_options(_request(), body)
    assert response.status_code == 200
    assert json.loads(response.body) == options
    from http.cookies import SimpleCookie

    from api.auth.webauthn.utils import CEREMONY_COOKIE_NAME

    generate.assert_awaited_once()
    assert generate.await_args.args == ("admin",)
    binding = generate.await_args.kwargs["ceremony_binding"]
    assert isinstance(binding, str) and binding
    cookie = SimpleCookie()
    cookie.load(response.headers["set-cookie"])
    assert cookie[CEREMONY_COOKIE_NAME].value == binding
    assert cookie[CEREMONY_COOKIE_NAME]["httponly"]
    assert cookie[CEREMONY_COOKIE_NAME]["secure"]


def test_users_route_binds_the_authenticator_instance_not_its_module():
    from api.admin.routes import users
    from api.auth.user_authenticator import UserAuthenticator

    assert isinstance(users.user_authenticator, UserAuthenticator)


async def test_vlan_transition_moves_the_binding_and_keeps_the_new_rule():
    from tests.fingerprint_storage import fingerprint_db

    from api.certificates.network.ip_binding import CertificateIPBinding
    from api.network.infrastructure.vlan_transition import vlan_transition_manager

    binding = CertificateIPBinding(
        certificate_serial="SERIAL1",
        username="admin",
        zone="trusted",
        ip_address="192.168.100.12",
    )
    primary_key = "cert_ip_binding:SERIAL1"
    mac_key = f"mac_cert_binding:{MAC}"
    mac_record = {
        "certificate_serial": "SERIAL1",
        "device_uuid": None,
        "username": "admin",
        "zone": "trusted",
    }
    database = fingerprint_db(
        initial={primary_key: binding.model_dump(mode="json"), mac_key: mac_record}
    )

    async def read_records(key):
        row = await database.get(key)
        return dict(row), dict(row)

    async def move(identifier, new_ip, identifier_type):
        binding.ip_address = new_ip
        return await database.set(primary_key, binding.model_dump(mode="json"))

    database.read_durable_records = AsyncMock(side_effect=read_records)
    binding_mgr = SimpleNamespace(
        update_ip=AsyncMock(side_effect=move), bind=AsyncMock()
    )
    firewall = SimpleNamespace(
        remove_certificate_rules_for_ip=AsyncMock(return_value=1),
        remove_certificate_rules=AsyncMock(),
    )
    with (
        patch(
            "api.certificates.network.ip_binding.cert_ip_binding_manager", binding_mgr
        ),
        patch("api.network.firewall.firewall_manager", firewall),
        patch("api.network.infrastructure.vlan_transition.db", database),
    ):
        await vlan_transition_manager._update_cert_ip_binding(
            "SERIAL1", "192.168.20.40", "trusted", "admin", mac_address=MAC
        )
        await vlan_transition_manager._cleanup_old_rules("192.168.100.12", "SERIAL1")

    binding_mgr.update_ip.assert_awaited_once_with(
        "SERIAL1", "192.168.20.40", identifier_type="cert"
    )
    binding_mgr.bind.assert_not_awaited()
    assert await database.get(mac_key) == mac_record
    firewall.remove_certificate_rules_for_ip.assert_awaited_once_with(
        "SERIAL1", "192.168.100.12", strict=True
    )
    firewall.remove_certificate_rules.assert_not_awaited()


async def test_removing_rules_for_one_address_keeps_the_others():
    from api.network import firewall as fw

    store = {
        "firewall_cert_rules:S": ["old", "new", "refused", "gone"],
        "firewall_rule:old": {"source_ip": "192.168.100.12"},
        "firewall_rule:new": {"source_ip": "192.168.20.40"},
        "firewall_rule:refused": {"source_ip": "192.168.100.12"},
    }

    async def get(key):
        return store.get(key)

    async def set_(key, value, **_):
        store[key] = value

    async def remove(rule_id):
        return rule_id != "refused"

    with (
        patch.object(fw.db, "get", get),
        patch.object(fw.db, "set", set_),
        patch.object(fw.db, "delete", AsyncMock()),
        patch.object(fw.firewall_manager, "remove_rule_by_id", side_effect=remove),
    ):
        removed = await fw.firewall_manager.remove_certificate_rules_for_ip(
            "S", "192.168.100.12"
        )
    assert removed == 1
    assert store["firewall_cert_rules:S"] == ["new", "refused"]


async def test_rule_audit_history_is_indexed_and_read_back():
    from api.network.ui import network_map as nm

    sorted_sets: dict[str, dict[str, float]] = {}
    values: dict[str, dict] = {}

    async def zadd(key, member, score):
        sorted_sets.setdefault(key, {})[member] = score
        return 1

    async def zrevrange(key, start, end):
        members = sorted(sorted_sets.get(key, {}).items(), key=lambda kv: -kv[1])
        return [m for m, _ in members][start : end + 1]

    async def set_(key, value, **_):
        values[key] = value

    async def get(key):
        return values.get(key)

    async def mget(keys):
        return [values.get(key) for key in keys]

    rule = SimpleNamespace(
        rule_id="r1",
        from_device=MAC,
        to_device="11:22:33:44:55:66",
        from_device_uuid=None,
        to_device_uuid=None,
        model_dump=lambda **_: {"rule_id": "r1"},
    )
    with (
        patch.object(nm.db, "zadd", zadd),
        patch.object(nm.db, "zrevrange", zrevrange),
        patch.object(nm.db, "expire", AsyncMock(return_value=True)) as expire,
        patch.object(nm.db, "set", set_),
        patch.object(nm.db, "get", get),
        patch.object(nm.db, "mget", mget),
    ):
        first = await nm.network_map_service._log_rule_audit(
            rule, nm.RuleAuditAction.CREATE, "admin"
        )
        second = await nm.network_map_service._log_rule_audit(
            rule, nm.RuleAuditAction.DELETE, "admin"
        )
        history = await nm.network_map_service.get_rule_audit_history("r1")
    assert first and second
    assert [e.audit_id for e in history] == [second, first]
    expire.assert_awaited()


async def test_emergency_status_reads_session_objects():
    from api.auth.session.manager import SessionInfo
    from api.security.emergency_access import emergency_access

    def session(sid, claims):
        return SessionInfo(
            session_id=sid,
            user_id="admin",
            device_fingerprint=None,
            ip_address=IP,
            user_agent="ua",
            created_at="2026-10-12T10:00:00+00:00",
            last_activity="2026-10-12T10:00:00+00:00",
            expires_at="2026-10-12T11:00:00+00:00",
            status="active",
            access_token_hash="h",
            refresh_token_hash=None,
            session_salt="s",
            extra_claims=claims,
        )

    sessions = [
        session(
            "emergency-session-1", {"emergency_access": True, "emergency_type": "seed"}
        ),
        session("plain-session-22222", None),
    ]
    with (
        patch(
            "api.auth.session.session_manager.get_user_sessions",
            AsyncMock(return_value=sessions),
        ),
        patch.object(
            emergency_access, "get_daily_emergency_usage", AsyncMock(return_value=0)
        ),
        patch.object(
            emergency_access,
            "check_time_window_availability",
            AsyncMock(return_value=True),
        ),
        patch.object(
            emergency_access,
            "is_admin_locked_out",
            AsyncMock(return_value=(False, None)),
        ),
    ):
        status = await emergency_access.get_emergency_access_status("admin")
    assert status["active_sessions"] == 1, status


async def test_lua_failure_returns_none_instead_of_raising():
    from api.core.database import UnifiedDatabase

    failure = AsyncMock()
    fake = SimpleNamespace(
        _should_attempt_redis=AsyncMock(return_value=True),
        redis_backend=SimpleNamespace(
            execute_lua=AsyncMock(side_effect=ConnectionError("x"))
        ),
        _record_redis_success=AsyncMock(),
        _record_redis_failure=failure,
    )
    assert await UnifiedDatabase.execute_lua(fake, "return 1", [], []) is None
    failure.assert_awaited_once_with()


@pytest.mark.parametrize("port", ["9443"])
def test_captive_portal_and_csrf_follow_gadnet_port(port):
    from api.network.zones.services import dhcp_service

    with patch.object(
        dhcp_service,
        "_get_system_value",
        side_effect=lambda k, d: port if k == "GADNET_PORT" else d,
    ):
        assert dhcp_service.DHCPService._captive_portal_url().endswith(
            f":{port}/.well-known/captive-portal"
        )
