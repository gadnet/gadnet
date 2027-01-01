from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest

from api.browser.remote_config import RemoteSettings
from api.browser.remote_policy import RemoteRefused, admit


def state():
    person = "3b1fd5b2-5718-4d25-861d-f16d471a2374"
    return [
        {
            "enabled": True,
            "port": 443,
            "device_mac": "aa:bb:cc:dd:ee:ff",
            "user_uuids": {"anna": person},
            "device_binding": {
                "assignment_id": "lease-assignment",
                "assigned_at": "2026-10-03T01:00:00+00:00",
                "zone_id": "trusted",
            },
        },
        RemoteSettings(requested_enabled=True),
        {"username": "anna", "user_uuid": person, "session_id": "app-key-bound"},
        {"uuid": person, "is_active": True},
        {
            "device_mac": "aa:bb:cc:dd:ee:ff",
            "assignment_id": "lease-assignment",
            "assigned_at": "2026-10-03T01:00:00+00:00",
            "zone_id": "trusted",
            "current_ip": "192.168.20.12",
        },
        {"192.168.20.1"},
    ]


def test_exact_grant():
    result = admit(*state())
    assert result["address"] == "192.168.20.12" and result["port"] == 443
    assert len(result["revision"]) == 64


@pytest.mark.parametrize(
    "change",
    [
        "disabled_transport",
        "disabled_resource",
        "revoked",
        "disabled_user",
        "recreated_account",
        "different_person",
        "removed_permission",
        "admin_zone",
        "isolation_zone",
        "reassigned_device",
        "new_assignment_time",
        "other_mac",
        "missing_lease",
        "router_ip",
        "public_ip",
        "loopback",
        "mapped_ipv6",
        "expired",
    ],
)
def test_changed_state_fails_closed(change):
    record, settings, session, user, device, addresses = deepcopy(state())
    if change == "disabled_transport":
        settings.requested_enabled = False
    elif change == "disabled_resource":
        record["enabled"] = False
    elif change == "revoked":
        session["revoked"] = True
    elif change == "disabled_user":
        user["is_active"] = False
    elif change == "recreated_account":
        user["uuid"] = "different-uuid"
    elif change == "different_person":
        session["username"] = "piotr"
    elif change == "removed_permission":
        record["user_uuids"] = {}
    elif change == "admin_zone":
        device["zone_id"] = "admin"
    elif change == "isolation_zone":
        device["zone_id"] = "isolation"
    elif change == "reassigned_device":
        device["assignment_id"] = "new-assignment"
    elif change == "new_assignment_time":
        device["assigned_at"] = "2026-10-04T01:00:00+00:00"
    elif change == "other_mac":
        device["device_mac"] = "aa:bb:cc:dd:ee:00"
    elif change == "missing_lease":
        device["current_ip"] = None
    elif change == "router_ip":
        device["current_ip"] = "192.168.20.1"
    elif change == "public_ip":
        device["current_ip"] = "8.8.8.8"
    elif change == "loopback":
        device["current_ip"] = "127.0.0.1"
    elif change == "mapped_ipv6":
        device["current_ip"] = "::ffff:192.168.20.12"
    elif change == "expired":
        record["expires_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    with pytest.raises(RemoteRefused):
        admit(record, settings, session, user, device, addresses)


def _native_input(**changes):
    from api.browser.remote_config import ResourceInput

    data = {
        "label": "Home Assistant",
        "device_mac": "AA:BB:CC:DD:EE:01",
        "service": "http",
        "port": 8123,
        "users": ["anna"],
        "sensitive": False,
        "native_access": True,
        "extra_ports": [8123, 1883],
        "allowed_packages": ["io.homeassistant.companion.android"],
    } | changes
    return ResourceInput.model_validate(data)


def test_native_resource_admits_its_exact_ports_only():
    resource = _native_input()
    assert resource.extra_ports == [1883]
    record, settings, session, user, device, addresses = deepcopy(state())
    record |= {"port": 8123, "native_access": True, "extra_ports": [1883]}
    assert admit(record, settings, session, user, device, addresses)["ports"] == [
        1883,
        8123,
    ]
    record["native_access"] = False
    assert admit(record, settings, session, user, device, addresses)["ports"] == [8123]


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"sensitive": True}, "sensitive resource"),
        ({"allowed_packages": []}, "Name the phone apps"),
        ({"allowed_packages": ["not a package"]}, "Android application id"),
        ({"allowed_packages": ["single"]}, "Android application id"),
        ({"extra_ports": [70000]}, "Invalid port"),
        ({"extra_ports": list(range(1, 10))}, "at most 7"),
        ({"device_grant_hours": 100}, "longer than system.conf"),
        ({"native_access": False}, "need phone app access"),
    ],
)
def test_native_resource_validation(changes, message):
    from pydantic import ValidationError

    with pytest.raises(ValidationError) as caught:
        _native_input(**changes)
    assert message in str(caught.value)


def test_plain_resource_keeps_its_old_shape():
    from api.browser.remote_config import ResourceInput, resource_ports

    plain = ResourceInput.model_validate(
        {
            "label": "NAS",
            "device_mac": "aa:bb:cc:dd:ee:02",
            "service": "https",
            "port": 5001,
            "users": ["anna"],
        }
    )
    assert plain.native_access is False and plain.extra_ports == []
    assert resource_ports({"port": 5001}) == [5001]
