from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.detection import spoof_tail as st

_MAC = "02:11:22:33:44:55"
_ETH = f"aa:bb:cc:dd:ee:ff:{_MAC}:08:00"


def _line(prefix: str, src: str = "192.168.1.30", dpt: str = "443") -> str:
    return (
        f"Oct 10 08:00:00 gadnet kern.warn kernel: [ 1.0] {prefix}IN=br-lan "
        f"OUT=eth0 MAC={_ETH} SRC={src} DST=1.2.3.4 LEN=60 PROTO=TCP DPT={dpt}"
    )


class _Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


@pytest.mark.parametrize(
    "prefix,kind,zone",
    [
        ("UNLEASED_SRC:", st.KIND_UNLEASED, None),
        ("UNLEASED_ADMIN_SRC:", st.KIND_UNLEASED, None),
        ("UNLEASED_DNS_SRC:", st.KIND_UNLEASED, None),
        ("MAC_SPOOF_trusted:", st.KIND_MAC_MISMATCH, "trusted"),
        ("MAC_SPOOF_IN_admin:", st.KIND_MAC_MISMATCH, "admin"),
        ("IPV6_SPOOF:", st.KIND_IPV6_FOREIGN, None),
    ],
)
def test_parse_every_pinning_prefix(prefix, kind, zone):
    assert st.parse_line(_line(prefix)) == (kind, "192.168.1.30", _MAC, zone)


def test_unrelated_lines_are_ignored():
    assert st.parse_line(_line("GADNET_PSCAN:")) is None
    assert st.parse_line("dnsmasq-dhcp: DHCPACK(br-lan) 192.168.1.30") is None


def test_a_short_burst_never_alerts():
    clock = _Clock()
    det = st.SpoofDetector(grace_seconds=120, cooldown_seconds=3600, clock=clock)
    det.observe(_line("UNLEASED_SRC:"))
    clock.t += 30
    det.observe(_line("UNLEASED_SRC:"))
    assert det.due() == []
    clock.t += 200
    assert det.due() == []
    assert det._pending == {}


def test_drops_that_last_the_grace_become_one_candidate():
    clock = _Clock()
    det = st.SpoofDetector(grace_seconds=120, cooldown_seconds=3600, clock=clock)
    for _ in range(13):
        det.observe(_line("UNLEASED_SRC:"))
        clock.t += 10
    ready = det.due()
    assert len(ready) == 1
    assert ready[0].kind == st.KIND_UNLEASED and ready[0].hits == 13
    assert det.due() == []


def test_cooldown_silences_the_same_mac():
    clock = _Clock()
    det = st.SpoofDetector(grace_seconds=20, cooldown_seconds=3600, clock=clock)
    for _ in range(3):
        det.observe(_line("UNLEASED_SRC:"))
        clock.t += 10
    (cand,) = det.due()
    det.mark_alerted(cand)
    for _ in range(5):
        det.observe(_line("UNLEASED_SRC:", src="192.168.1.31"))
        clock.t += 10
    assert det.due() == []


def test_mac_spoof_outranks_unleased_for_the_same_pair():
    clock = _Clock()
    det = st.SpoofDetector(grace_seconds=20, cooldown_seconds=0, clock=clock)
    det.observe(_line("UNLEASED_SRC:"))
    clock.t += 25
    det.observe(_line("MAC_SPOOF_trusted:"))
    (cand,) = det.due()
    assert cand.kind == st.KIND_MAC_MISMATCH and cand.zone == "trusted"


def _cand(kind=st.KIND_UNLEASED):
    return st.SpoofCandidate("192.168.1.30", _MAC, kind, None, 0.0, 130.0, 13)


@pytest.mark.asyncio
async def test_a_lease_found_on_recheck_rebuilds_pins_instead_of_alerting():
    svc = SimpleNamespace(
        _collect_lease_pins=AsyncMock(
            return_value={"192.168.1.30": (_MAC.upper(), "trusted")}
        ),
        reconcile_mac_ip_pinning=AsyncMock(return_value=(True, "ok")),
    )
    prod = st.SpoofAlertProducer()
    with patch.object(prod, "_firewall_service", return_value=svc), patch.object(
        prod, "_alert", AsyncMock()
    ) as alert:
        assert await prod.handle(_cand()) is False
    svc.reconcile_mac_ip_pinning.assert_awaited_once()
    alert.assert_not_awaited()


@pytest.mark.asyncio
async def test_no_lease_alerts_admins_and_never_publishes_detection_events():
    svc = SimpleNamespace(
        _collect_lease_pins=AsyncMock(return_value={}),
        reconcile_mac_ip_pinning=AsyncMock(),
    )
    prod = st.SpoofAlertProducer()
    notify = AsyncMock(return_value=1)
    audit = SimpleNamespace(log_security_event=AsyncMock())
    with patch.object(prod, "_firewall_service", return_value=svc), patch(
        "api.infrastructure.notifications.dispatch.notify_admins", notify
    ), patch(
        "api.infrastructure.logging.audit_logger.audit_logger", audit
    ), patch.object(
        prod, "_label", AsyncMock(return_value="Phone (02:11:22:33:44:55)")
    ), patch(
        "api.detection.volumetric.publish_detection_events"
    ) as publish:
        assert await prod.handle(_cand()) is True
    svc.reconcile_mac_ip_pinning.assert_not_awaited()
    publish.assert_not_called()
    kwargs = notify.await_args.kwargs
    assert kwargs["notification_type"] == "ip_spoof"
    assert "192.168.1.30" in kwargs["body"] and "Phone" in kwargs["body"]
    audit.log_security_event.assert_awaited_once()
    assert audit.log_security_event.await_args.kwargs["details"]["kind"] == (
        st.KIND_UNLEASED
    )


@pytest.mark.asyncio
async def test_a_spoof_of_another_devices_lease_is_alerted():
    svc = SimpleNamespace(
        _collect_lease_pins=AsyncMock(
            return_value={"192.168.1.30": ("02:99:99:99:99:99", "trusted")}
        ),
        reconcile_mac_ip_pinning=AsyncMock(),
    )
    prod = st.SpoofAlertProducer()
    with patch.object(prod, "_firewall_service", return_value=svc), patch.object(
        prod, "_alert", AsyncMock()
    ) as alert:
        assert await prod.handle(_cand(st.KIND_MAC_MISMATCH)) is True
    alert.assert_awaited_once()
    svc.reconcile_mac_ip_pinning.assert_not_awaited()


@pytest.mark.asyncio
async def test_stage1_does_not_start():
    prod = st.SpoofAlertProducer()
    cfg = SimpleNamespace(
        monitoring=SimpleNamespace(
            SPOOF_ALERT_ENABLED=True,
            SPOOF_ALERT_GRACE_SECONDS=120,
            SPOOF_ALERT_COOLDOWN_SECONDS=3600,
            KERNEL_LOG_PATH="/nonexistent",
        )
    )
    with patch("api.core.config.get_config", return_value=cfg), patch(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=False)
    ):
        assert await prod.start() is False
    assert prod._task is None
