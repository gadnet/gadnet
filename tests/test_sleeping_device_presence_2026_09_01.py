import pytest

from api.detection.anomaly_detector import _drivers_are_context_only
from api.devices.manager import (
    _IP_NEIGH_STATE_PATTERN,
    _NEIGH_STATES_PRESENT,
)
from api.network.infrastructure.dhcp_events import DHCPEventHandler


class TestNeighbourStateParsing:

    @pytest.mark.parametrize(
        ("line", "expected"),
        [
            ("192.168.1.8 dev br-lan lladdr 08:be:ac:00:53:87 REACHABLE", "REACHABLE"),
            ("192.168.1.8 dev br-lan lladdr 08:be:ac:00:53:87 STALE", "STALE"),
            ("192.168.1.8 dev br-lan lladdr 08:be:ac:00:53:87 FAILED", "FAILED"),
            ("192.168.1.8 dev br-lan lladdr 08:be:ac:00:53:87 DELAY", "DELAY"),
            ("192.168.1.8 dev br-lan lladdr 08:be:ac:00:53:87 PERMANENT", "PERMANENT"),
        ],
    )
    def test_state_is_extracted(self, line, expected):
        match = _IP_NEIGH_STATE_PATTERN.search(line.strip())
        assert match is not None
        assert match.group(1) == expected

    def test_line_without_state_is_ambiguous_not_present(self):
        line = "192.168.1.8 dev br-lan lladdr 08:be:ac:00:53:87"
        match = _IP_NEIGH_STATE_PATTERN.search(line.strip())
        state = match.group(1) if match else ""
        assert state not in _NEIGH_STATES_PRESENT

    def test_stale_is_not_treated_as_present(self):
        assert "STALE" not in _NEIGH_STATES_PRESENT

    def test_failed_is_not_treated_as_present(self):
        assert "FAILED" not in _NEIGH_STATES_PRESENT
        assert "INCOMPLETE" not in _NEIGH_STATES_PRESENT

    def test_only_confirmed_states_count_as_present(self):
        assert frozenset({"PERMANENT", "NOARP", "REACHABLE"}) == _NEIGH_STATES_PRESENT


class TestDnsmasqDurationParsing:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("12h", 43200),
            ("2m", 120),
            ("45s", 45),
            ("1d", 86400),
            ("2w", 1209600),
            ("3600", 3600),
            ("  12H  ", 43200),
        ],
    )
    def test_parses_dnsmasq_forms(self, value, expected):
        assert DHCPEventHandler._parse_dnsmasq_duration(value) == expected

    @pytest.mark.parametrize("value", ["infinite", "", None, "abc", "0", "-5"])
    def test_unbounded_or_unparseable_yields_none(self, value):
        assert DHCPEventHandler._parse_dnsmasq_duration(value) is None


class TestLeaseTeardownClassification:

    @staticmethod
    def _record(age_seconds: float) -> dict:
        from datetime import UTC, datetime, timedelta

        return {
            "ip_address": "192.168.1.8",
            "hostname": "admin-device",
            "last_seen": (
                datetime.now(UTC) - timedelta(seconds=age_seconds)
            ).isoformat(),
        }

    def test_lease_that_ran_its_full_term_is_expired(self):
        handler = DHCPEventHandler()
        assert handler._classify_lease_teardown(self._record(43200)) == "expired"

    def test_lease_torn_down_early_is_a_release(self):
        handler = DHCPEventHandler()
        assert handler._classify_lease_teardown(self._record(600)) == "released"

    def test_slack_absorbs_reaping_jitter(self):
        handler = DHCPEventHandler()
        assert handler._classify_lease_teardown(self._record(43200 - 30)) == "expired"

    @pytest.mark.parametrize(
        "record",
        [None, {}, {"ip_address": "192.168.1.8"}, {"last_seen": "not-a-timestamp"}],
    )
    def test_missing_or_unusable_record_is_unknown_not_a_guess(self, record):
        handler = DHCPEventHandler()
        assert handler._classify_lease_teardown(record) == "unknown"


class TestContextOnlyAnomalySuppression:
    def test_time_of_day_only_anomaly_is_suppressed(self):
        assert _drivers_are_context_only(["is_night", "hour", "zone"]) is True

    def test_behavioural_driver_keeps_the_alert(self):
        assert (
            _drivers_are_context_only(["day_of_week", "hour", "connections"]) is False
        )

    @pytest.mark.parametrize(
        "drivers",
        [["bandwidth"], ["latency", "packet_loss"], ["value"], ["duration"]],
    )
    def test_purely_behavioural_drivers_keep_the_alert(self, drivers):
        assert _drivers_are_context_only(drivers) is False

    @pytest.mark.parametrize("drivers", [None, []])
    def test_absent_drivers_are_never_suppressed(self, drivers):
        assert _drivers_are_context_only(drivers) is False


class TestPresenceProbe:

    pytestmark = pytest.mark.asyncio

    @staticmethod
    def _manager():
        from api.devices.manager import DeviceManager

        return DeviceManager()

    @staticmethod
    def _device(ip="192.168.1.8"):
        from api.devices.manager import DeviceInfo

        return DeviceInfo(mac_address="08:be:ac:00:53:87", ip_address=ip)

    async def test_reachable_device_is_online_without_probing(self, monkeypatch):
        manager = self._manager()
        manager._neigh_states = {"192.168.1.8": "REACHABLE"}
        calls = []

        async def _never(cmd, ignore_errors=False):
            calls.append(cmd)
            return (0, "", "")

        monkeypatch.setattr(
            "api.devices.manager.execute_validated_device_command", _never
        )
        device = self._device()
        await manager._resolve_presence([device])

        assert device.is_online is True
        assert calls == [], "a kernel-confirmed neighbour must not be probed"

    async def test_stale_entry_that_answers_is_online(self, monkeypatch):
        manager = self._manager()
        manager._neigh_states = {"192.168.1.8": "STALE"}
        manager._neigh_ifaces = {"192.168.1.8": "br-lan"}

        async def _answers(cmd, ignore_errors=False):
            return (0, "Unicast reply from 192.168.1.8", "")

        monkeypatch.setattr(
            "api.devices.manager.execute_validated_device_command", _answers
        )
        device = self._device()
        await manager._resolve_presence([device])

        assert device.is_online is True

    async def test_sleeping_device_with_stale_entry_is_marked_offline(
        self, monkeypatch
    ):
        manager = self._manager()
        manager._neigh_states = {"192.168.1.8": "STALE"}
        manager._neigh_ifaces = {"192.168.1.8": "br-lan"}
        seen = []

        async def _no_reply(cmd, ignore_errors=False):
            seen.append(cmd)
            return (1, "", "")

        monkeypatch.setattr(
            "api.devices.manager.execute_validated_device_command", _no_reply
        )
        device = self._device()
        await manager._resolve_presence([device])

        assert device.is_online is False
        assert seen, "an unconfirmed device must be probed"
        assert seen[0][0] == "arping"
        assert "-I" in seen[0] and "br-lan" in seen[0]
        assert "192.168.1.8" in seen[0]

    async def test_device_with_no_neighbour_entry_is_probed(self, monkeypatch):
        manager = self._manager()
        manager._neigh_states = {}
        manager._neigh_ifaces = {}

        async def _no_reply(cmd, ignore_errors=False):
            return (1, "", "")

        monkeypatch.setattr(
            "api.devices.manager.execute_validated_device_command", _no_reply
        )
        device = self._device()
        await manager._resolve_presence([device])

        assert device.is_online is False

    async def test_permission_denial_never_marks_devices_offline(self, monkeypatch):
        manager = self._manager()
        manager._neigh_states = {"192.168.1.8": "STALE"}

        async def _refused(cmd, ignore_errors=False):
            return (1, "", "arping: socket: Operation not permitted")

        monkeypatch.setattr(
            "api.devices.manager.execute_validated_device_command", _refused
        )
        device = self._device()
        await manager._resolve_presence([device])

        assert device.is_online is True, (
            "a denied probe is UNDETERMINED; treating it as absence would mark "
            "every device on the LAN offline at once"
        )

    async def test_probe_skipped_above_the_device_cap(self, monkeypatch):
        manager = self._manager()
        calls = []

        async def _counting(cmd, ignore_errors=False):
            calls.append(cmd)
            return (1, "", "")

        monkeypatch.setattr(
            "api.devices.manager.execute_validated_device_command", _counting
        )
        monkeypatch.setattr(
            "api.core.config._get_system_value",
            lambda key, default=None, cast=None: (
                2 if key == "DEVICE_PRESENCE_PROBE_MAX_DEVICES" else default
            ),
        )
        devices = [self._device(f"192.168.1.{n}") for n in (8, 9, 10)]
        manager._neigh_states = {}
        await manager._resolve_presence(devices)

        assert calls == []
        assert all(d.is_online for d in devices), "capped tick must change nothing"
