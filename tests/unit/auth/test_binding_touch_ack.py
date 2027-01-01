import asyncio
from datetime import timedelta

import pytest
from tests.unit.auth.test_binding_touch_expiry import (
    NOW,
    _seed,
)
from tests.unit.auth.test_binding_touch_expiry import (
    touch_manager as touch_manager,  # noqa: PLC0414
)
from tests.unit.auth.test_transition_token_persistence import (
    native_store as native_store,  # noqa: PLC0414
)

from api.certificates.network import ip_binding


@pytest.mark.parametrize("device_uuid", [None, "00000000-0000-4000-8000-000000000001"])
@pytest.mark.parametrize("phase", ["snapshot", "live"])
@pytest.mark.parametrize("stage", ["primary", "reverse"])
@pytest.mark.parametrize("fault", [False, None, 1, "ok", "exception", "cancel"])
async def test_touch_failure_requires_snapshot_retry(
    native_store, touch_manager, monkeypatch, device_uuid, phase, stage, fault
):
    monkeypatch.setattr(ip_binding, "_touch_persist_interval_sec", lambda: 300)
    throttle = ip_binding.PersistThrottle()
    monkeypatch.setattr(ip_binding, "_touch_persist_throttle", throttle)
    primary = await _seed(
        native_store, device_uuid, expires_at=NOW + timedelta(hours=1)
    )
    reverse = "ip_cert_binding:192.168.5.8"
    target = primary if stage == "primary" else reverse
    if phase == "live":
        assert throttle.should_persist(f"touch:{device_uuid or 'OWN'}", 300) is True
    armed = True
    calls = []

    def wrap(original, kind):
        async def write(key, value, *args, **kwargs):
            nonlocal armed
            calls.append((kind, key))
            if key == target and armed:
                armed = False
                if fault == "exception":
                    raise RuntimeError("write interrupted")
                if fault == "cancel":
                    raise asyncio.CancelledError()
                return fault
            return await original(key, value, *args, **kwargs)

        return write

    monkeypatch.setattr(native_store, "set", wrap(native_store.set, "live"))
    monkeypatch.setattr(
        native_store, "set_durable", wrap(native_store.set_durable, "snapshot")
    )
    if fault in ("exception", "cancel"):
        error = RuntimeError if fault == "exception" else asyncio.CancelledError
        with pytest.raises(error):
            await touch_manager.touch(device_uuid or "OWN")
    else:
        assert await touch_manager.touch(device_uuid or "OWN") is False
    if stage == "primary":
        assert all(key != reverse for _, key in calls)
    calls.clear()
    assert await touch_manager.touch(device_uuid or "OWN") is True
    assert calls == [("snapshot", primary), ("snapshot", reverse)]
    row = await native_store.get(primary)
    assert await native_store.confirm_durable_value(primary, row) is True
    assert (
        await native_store.confirm_durable_value(
            reverse, {"device_uuid": device_uuid, "certificate_serial": "OWN"}
        )
        is True
    )
