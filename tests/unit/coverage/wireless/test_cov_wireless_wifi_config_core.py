from __future__ import annotations

import importlib
import os
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_wireless_helpers import (
    HOSTAPD_TEXT,
    FakeConfPath,
    FakeDb,
    RaisingDb,
    build_wifi_manager,
)

wc = importlib.import_module("api.network.wireless.wifi_config")
MOD = "api.network.wireless.wifi_config"
RATE_PKG = "api.infrastructure.middleware.rate_limiting"


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    return build_wifi_manager(tmp_path, monkeypatch)


@pytest.fixture
def fake_db():
    fake = FakeDb()
    with patch(f"{MOD}.db", fake):
        yield fake


@pytest.fixture
def audit():
    a = MagicMock()
    a.log_security_event = AsyncMock()
    with patch(f"{MOD}.audit_logger", a):
        yield a


def _cfg(**kw):
    base = {
        "ssid": "HomeNet",
        "password": "supersecret123",
        "interface": "wlan0",
        "channel": 6,
        "security_mode": wc.WiFiSecurityMode.WPA2,
        "last_modified": datetime.now(UTC),
        "modified_by": "admin",
    }
    base.update(kw)
    return wc.WiFiConfig(**base)


async def test_initialize_marks_ready_and_schedules_radio_apply(mgr, fake_db):
    fake_db.store[mgr.config_metadata_key] = {"last_modified": "2026-01-01"}
    applied = AsyncMock()
    with patch.object(mgr, "apply_runtime_radio_settings", applied):
        await mgr.initialize()
        for task in list(mgr._radio_apply_tasks):
            await task
    assert mgr.is_ready is True
    applied.assert_awaited_once()


async def test_initialize_with_existing_file_and_db_failure(mgr):
    mgr.hostapd_config_path.write_text("x")
    with patch(f"{MOD}.db", RaisingDb()), pytest.raises(wc.NetworkError):
        await mgr.initialize()
    assert mgr.is_ready is False


@pytest.mark.parametrize(
    "ssid, ok, fragment",
    [
        ("", False, "empty"),
        ("x" * 33, False, "exceed"),
        ("Café", False, "printable ASCII"),
        ("Bob's Net & Co", True, ""),
    ],
)
def test_validate_ssid(mgr, ssid, ok, fragment):
    valid, error = mgr.validate_ssid(ssid)
    assert valid is ok
    assert fragment in error


def test_validate_ssid_min_length_and_normalize_error(mgr):
    mgr.SSID_MIN_LENGTH = 3
    assert mgr.validate_ssid("ab") == (False, "SSID must be at least 3 character")
    with patch(f"{MOD}.unicodedata.normalize", side_effect=ValueError("bad")):
        assert mgr.validate_ssid("abc")[1] == "SSID contains invalid Unicode characters"


@pytest.mark.parametrize(
    "password, ok, fragment",
    [
        ("", False, "empty"),
        ("short", False, "at least 8"),
        ("p" * 64, False, "exceed 63"),
        ("pässwordlong", False, "printable ASCII"),
        ("good;pass&word", True, ""),
    ],
)
def test_validate_password(mgr, password, ok, fragment):
    valid, error = mgr.validate_password(password)
    assert valid is ok
    assert fragment in error


def test_validate_password_normalize_error(mgr):
    with patch(f"{MOD}.unicodedata.normalize", side_effect=ValueError("bad")):
        assert mgr.validate_password("longenough")[0] is False


def _net(**kw):
    defaults = {"WIFI_DFS_AP_ENABLED": False, "AP_ISOLATION": True}
    defaults.update(kw)
    return SimpleNamespace(
        network=SimpleNamespace(**defaults),
        security=SimpleNamespace(
            WIFI_WPA3_SAE_AP_ENABLED=False, RATE_LIMIT_WIFI_CONFIG="5/minute"
        ),
    )


def test_validate_channel_bands_and_dfs(mgr):
    assert mgr.validate_channel(6)[0] is True
    assert mgr.validate_channel(14)[0] is False
    assert mgr.validate_channel(37, band="5GHz")[0] is False
    assert "Invalid band" in mgr.validate_channel(6, band="6GHz")[1]
    with patch(f"{MOD}.get_config", return_value=_net()):
        valid, err = mgr.validate_channel(52, band="5GHz")
    assert valid is False and "DFS" in err
    with patch(f"{MOD}.get_config", return_value=_net(WIFI_DFS_AP_ENABLED=True)):
        assert mgr.validate_channel(52, band="5GHz") == (True, "")


def test_allowed_channels_fallback_and_dfs_strip(mgr):
    with (
        patch(
            "api.infrastructure.configuration.config_store.WIFI_CHANNELS_BY_COUNTRY",
            {},
        ),
        patch(f"{MOD}.get_config", return_value=_net()),
    ):
        five = mgr._allowed_channels_for("PL", wc.radio_profile.BAND_5)
        two = mgr._allowed_channels_for("PL", wc.radio_profile.BAND_24)
    assert 36 in five and 52 not in five
    assert two == set(mgr.VALID_CHANNELS_2GHZ)


@pytest.mark.parametrize(
    "args, expected",
    [
        (("", "supersecret123", 6, "PL"), (False, "SSID cannot be empty", 0)),
        (("Net", "short", 6, "PL"), (False, None, 0)),
        (("Net", "supersecret123", 15, "PL"), (False, None, 0)),
        (("Net", "supersecret123", None, "pl"), (False, None, 0)),
        (("Net", "supersecret123", None, "PL"), (True, "", 6)),
        (("Net", "supersecret123", 36, "PL"), (True, "", 36)),
    ],
)
def test_validate_config_inputs(mgr, args, expected):
    ok, err, channel = mgr._validate_config_inputs(*args, "admin")
    assert ok is expected[0]
    assert channel == expected[2]
    if expected[1] is not None:
        assert err == expected[1]


async def test_get_current_config_missing_file_returns_none(mgr):
    assert await mgr.get_current_config() is None


async def test_get_current_config_parses_metadata(mgr, fake_db, tmp_path):
    fake_db.store[mgr.config_metadata_key] = {
        "last_modified": "2026-05-01T10:00:00+00:00",
        "modified_by": "root-admin",
    }
    mgr.hostapd_config_path = FakeConfPath(tmp_path / "hostapd.conf")
    with patch(f"{MOD}.priv_read_async", AsyncMock(return_value=HOSTAPD_TEXT.encode())):
        cfg = await mgr.get_current_config()
    assert cfg.ssid == "HomeNet"
    assert cfg.security_mode == wc.WiFiSecurityMode.WPA2_WPA3
    assert cfg.channel_width == "auto"
    assert cfg.pmf_mode == "optional"
    assert cfg.tx_power_dbm == 17
    assert cfg.hidden is True
    assert cfg.max_clients == 200
    assert cfg.country_code == "DE"
    assert cfg.wmm_enabled is False
    assert cfg.beacon_interval == 200
    assert cfg.dtim_period == 2
    assert cfg.disable_legacy_rates is True
    assert cfg.he_enabled is True
    assert cfg.modified_by == "root-admin"
    assert cfg.last_modified.year == 2026
    as_dict = cfg.to_dict()
    assert as_dict["password"] == "********"
    assert as_dict["wifi6_11ax"] is True


@pytest.mark.parametrize(
    "body, mode, width, pmf",
    [
        (
            "wpa_key_mgmt=SAE\nvht_oper_chwidth=1\nieee80211w=2\n"
            "# gadnet-security-mode=bogus\n# gadnet-tx-power-dbm=x\n",
            wc.WiFiSecurityMode.WPA3,
            "80",
            "required",
        ),
        (
            "wpa_key_mgmt=WPA-PSK SAE\nht_capab=[HT40+]\n",
            wc.WiFiSecurityMode.WPA2_WPA3,
            "40",
            None,
        ),
        ("wpa_key_mgmt=WPA-PSK\n", wc.WiFiSecurityMode.WPA2, "20", None),
    ],
)
async def test_get_current_config_infers_from_directives(
    mgr, fake_db, tmp_path, body, mode, width, pmf
):
    mgr.hostapd_config_path = FakeConfPath(tmp_path / "hostapd.conf")
    text = "ssid=X\nchannel=6\n" + body
    with patch(f"{MOD}.priv_read_async", AsyncMock(return_value=text.encode())):
        cfg = await mgr.get_current_config()
    assert cfg.security_mode == mode
    assert cfg.channel_width == wc.radio_profile.WIDTH_20.replace("20", width)
    if pmf is not None:
        assert cfg.pmf_mode == pmf
    assert cfg.tx_power_dbm == 0


async def test_get_current_config_fixes_insecure_permissions(mgr, fake_db, tmp_path):
    mgr.hostapd_config_path = FakeConfPath(
        tmp_path / "hostapd.conf", modes=[0o100644, 0o100600]
    )
    chmod = AsyncMock()
    with (
        patch(f"{MOD}.priv_chmod_async", chmod),
        patch(f"{MOD}.priv_read_async", AsyncMock(return_value=b"ssid=Fixed\n")),
    ):
        cfg = await mgr.get_current_config()
    chmod.assert_awaited_once_with("600", str(mgr.hostapd_config_path), timeout=5.0)
    assert cfg.ssid == "Fixed"


async def test_get_current_config_refuses_unfixable_permissions(mgr, tmp_path):
    mgr.hostapd_config_path = FakeConfPath(tmp_path / "hostapd.conf", modes=[0o100644])
    read = AsyncMock()
    with (
        patch(f"{MOD}.priv_chmod_async", AsyncMock(side_effect=OSError("denied"))),
        patch(f"{MOD}.priv_read_async", read),
    ):
        assert await mgr.get_current_config() is None
    read.assert_not_awaited()


async def test_get_current_config_read_error_returns_none(mgr, tmp_path):
    mgr.hostapd_config_path = FakeConfPath(tmp_path / "hostapd.conf")
    with patch(f"{MOD}.priv_read_async", AsyncMock(side_effect=OSError("io"))):
        assert await mgr.get_current_config() is None


def _pipeline(mgr, **overrides):
    patches = {
        "_check_config_rate_limits": AsyncMock(return_value=(True, None)),
        "get_current_config": AsyncMock(return_value=None),
        "_backup_config": AsyncMock(return_value=True),
        "resolve_he_bands": AsyncMock(return_value=frozenset()),
        "_write_and_test_config": AsyncMock(return_value=(True, "")),
        "_log_config_change": AsyncMock(),
        "_restart_hostapd": AsyncMock(return_value=(True, "ok")),
        "_restore_latest_backup": AsyncMock(return_value=True),
    }
    patches.update(overrides)
    return patches


def _apply(mgr, patches):
    from contextlib import ExitStack

    stack = ExitStack()
    for name, value in patches.items():
        stack.enter_context(patch.object(mgr, name, value))
    return stack


async def test_save_config_only_success(mgr):
    p = _pipeline(mgr, _backup_config=AsyncMock(return_value=False))
    with _apply(mgr, p):
        ok, msg, cfg, kind = await mgr.save_config_only(
            "HomeNet",
            "supersecret123",
            "admin",
            channel=11,
            radio=wc.WiFiRadioSettings(),
        )
    assert (ok, kind) == (True, "")
    assert cfg.channel == 11
    content = p["_write_and_test_config"].await_args.args[0]
    assert "ssid=HomeNet" in content
    p["_log_config_change"].assert_awaited_once()
    p["_restart_hostapd"].assert_not_awaited()


@pytest.mark.parametrize(
    "override, kind",
    [
        (
            {"_check_config_rate_limits": AsyncMock(return_value=(False, "slow"))},
            "ratelimit",
        ),
        ({"_write_and_test_config": AsyncMock(return_value=(False, "disk"))}, "infra"),
        ({"get_current_config": AsyncMock(side_effect=RuntimeError("x"))}, "infra"),
    ],
)
async def test_save_config_only_failures(mgr, override, kind):
    with _apply(mgr, _pipeline(mgr, **override)):
        ok, _msg, cfg, got = await mgr.save_config_only(
            "HomeNet", "supersecret123", "admin", radio=wc.WiFiRadioSettings()
        )
    assert (ok, cfg, got) == (False, None, kind)


async def test_save_config_only_validation_failures(mgr):
    with _apply(mgr, _pipeline(mgr)):
        bad_radio = wc.WiFiRadioSettings(channel_width="999")
        res = await mgr.save_config_only("N", "supersecret123", "a", radio=bad_radio)
        assert res[0] is False and res[3] == "validation"
        res = await mgr.save_config_only(
            "N", "short", "a", radio=wc.WiFiRadioSettings()
        )
        assert res[3] == "validation"


async def test_update_config_success_and_failures(mgr):
    p = _pipeline(mgr)
    with _apply(mgr, p):
        ok, msg = await mgr.update_config(
            "HomeNet", "supersecret123", "admin", radio=wc.WiFiRadioSettings()
        )
    assert ok is True and "active" in msg
    p["_restart_hostapd"].assert_awaited_once()

    for override, fragment in [
        (
            {"_check_config_rate_limits": AsyncMock(return_value=(False, "slow"))},
            "slow",
        ),
        ({"_backup_config": AsyncMock(return_value=False)}, "backup failed"),
        ({"_write_and_test_config": AsyncMock(return_value=(False, "disk"))}, "disk"),
        ({"resolve_he_bands": AsyncMock(side_effect=RuntimeError("he"))}, "he"),
    ]:
        with _apply(mgr, _pipeline(mgr, **override)):
            ok, msg = await mgr.update_config(
                "HomeNet", "supersecret123", "admin", radio=wc.WiFiRadioSettings()
            )
        assert ok is False and fragment in msg

    with _apply(mgr, _pipeline(mgr)):
        ok, msg = await mgr.update_config(
            "HomeNet", "supersecret123", "a", radio=wc.WiFiRadioSettings(pmf_mode="x")
        )
        assert ok is False
        ok, msg = await mgr.update_config(
            "", "supersecret123", "a", radio=wc.WiFiRadioSettings()
        )
        assert (ok, msg) == (False, "SSID cannot be empty")


async def test_update_config_restart_failure_restores_backup(mgr):
    p = _pipeline(mgr, _restart_hostapd=AsyncMock(return_value=(False, "dead")))
    with _apply(mgr, p):
        ok, msg = await mgr.update_config(
            "HomeNet", "supersecret123", "admin", radio=wc.WiFiRadioSettings()
        )
    assert ok is False and "dead" in msg
    p["_restore_latest_backup"].assert_awaited_once()
    assert p["_restart_hostapd"].await_count == 2


async def test_rate_limits_ip_user_and_allowed(mgr, audit):
    from api.infrastructure.middleware.rate_limiting import RateLimitStatus

    limited = (RateLimitStatus.LIMITED, {"retry_after": 600})
    ok_status = next(s for s in RateLimitStatus if s != RateLimitStatus.LIMITED)
    allowed = (ok_status, {})

    check = AsyncMock(side_effect=[limited])
    with (
        patch(f"{RATE_PKG}.check_auth_rate_limit", check),
        patch(f"{MOD}.get_config", return_value=_net()),
        patch("api.core.config.get_config", return_value=_net()),
    ):
        ok, msg = await mgr._check_config_rate_limits("admin", "10.0.0.2")
    assert ok is False and "10 minutes" in msg
    assert check.await_args.kwargs["window_seconds"] == 60
    assert check.await_args.kwargs["limit"] == 10
    assert audit.log_security_event.await_args.kwargs["event_type"] == (
        "wifi_config_ip_rate_limit_exceeded"
    )

    bad = _net()
    bad.security.RATE_LIMIT_WIFI_CONFIG = "garbage"
    check = AsyncMock(side_effect=[allowed, limited])
    with (
        patch(f"{RATE_PKG}.check_auth_rate_limit", check),
        patch("api.core.config.get_config", return_value=bad),
    ):
        ok, msg = await mgr._check_config_rate_limits("admin", "10.0.0.2")
    assert ok is False and "Too many WiFi" in msg
    assert check.await_args.kwargs == {
        "identifier": "wifi_config:admin",
        "limit": 10,
        "window_seconds": 3600,
    }

    check = AsyncMock(return_value=allowed)
    with (
        patch(f"{RATE_PKG}.check_auth_rate_limit", check),
        patch("api.core.config.get_config", return_value=_net()),
    ):
        assert await mgr._check_config_rate_limits("admin", None) == (True, None)
    check.assert_awaited_once()


VALID = "interface=wlan0\nssid=Net\nchannel=6\nwpa=2\nwpa_passphrase=supersecret\n"


@pytest.mark.parametrize(
    "content, expected",
    [
        ("", True),
        ("ssid=Net\n", False),
        (VALID.replace("channel=6", "channel=x"), False),
        (VALID.replace("channel=6", "channel=200"), False),
        (VALID + "hw_mode=z\n", False),
        (VALID.replace("wpa=2", "wpa=3"), False),
        (VALID.replace("ssid=Net", "ssid=" + "n" * 33), False),
        (VALID.replace("supersecret", "short"), False),
        ("# c\nnoequals\n" + VALID + "hw_mode=a\n", True),
    ],
)
async def test_test_config(mgr, content, expected):
    assert (
        await mgr._test_config(mgr.hostapd_config_path, config_content=content)
        is expected
    )


async def test_write_and_test_config_paths(mgr):
    privileged = "api.infrastructure.system.privileged"
    restore = AsyncMock(return_value=True)
    with (
        patch.object(mgr, "_restore_latest_backup", restore),
        patch(f"{MOD}.priv_write_async", AsyncMock(side_effect=OSError("ro"))),
    ):
        ok, err = await mgr._write_and_test_config(VALID)
    assert ok is False and "Cannot write temp config" in err
    restore.assert_awaited_once()

    remove = AsyncMock(side_effect=OSError("gone"))
    with (
        patch(f"{MOD}.priv_write_async", AsyncMock()),
        patch(f"{MOD}.priv_remove_async", remove),
    ):
        assert await mgr._write_and_test_config("ssid=only\n") == (
            False,
            "Configuration syntax test failed",
        )
    remove.assert_awaited_once()

    with (
        patch.object(mgr, "_restore_latest_backup", AsyncMock()),
        patch(f"{MOD}.priv_write_async", AsyncMock()),
        patch(f"{privileged}.priv_move_async", AsyncMock(side_effect=OSError("mv"))),
    ):
        ok, err = await mgr._write_and_test_config(VALID)
    assert ok is False and "move config" in err

    move = AsyncMock()
    chmod = AsyncMock()
    with (
        patch(f"{MOD}.priv_write_async", AsyncMock()),
        patch(f"{privileged}.priv_move_async", move),
        patch(f"{MOD}.priv_chmod_async", chmod),
    ):
        assert await mgr._write_and_test_config(VALID) == (True, "")
    assert move.await_args.args == (
        str(mgr.hostapd_config_path.with_suffix(".tmp")),
        str(mgr.hostapd_config_path),
    )
    chmod.assert_awaited_once()


async def test_log_config_change_records_downgrade_and_survives_notify_error(
    mgr, fake_db, audit
):
    notif = MagicMock()
    notif.send_security_alert = AsyncMock(side_effect=RuntimeError("push down"))
    new = _cfg(security_mode=wc.WiFiSecurityMode.WPA3)
    with (
        patch(f"{MOD}.get_config", return_value=_net()),
        patch(
            "api.infrastructure.notifications.notification_system.notification_system",
            notif,
        ),
    ):
        await mgr._log_config_change(new, _cfg(ssid="Old"), "admin")
    events = [c.kwargs["event_type"] for c in audit.log_security_event.await_args_list]
    assert events == ["wifi_config_changed", "wifi_wpa3_downgraded_unsupported_radio"]
    assert (
        audit.log_security_event.await_args_list[0].kwargs["details"]["old_ssid"]
        == "Old"
    )
    assert fake_db.store[mgr.config_metadata_key]["security_mode"] == "wpa3"
    notif.send_security_alert.assert_awaited_once()


async def test_backup_without_file_is_success(mgr, fake_db):
    assert await mgr._backup_config("admin") is True
    assert list(mgr.backup_dir.iterdir()) == []


async def test_backup_writes_file_and_metadata(mgr, fake_db):
    mgr.hostapd_config_path.write_text("x")
    for i in range(11):
        old = mgr.backup_dir / f"hostapd.conf.backup.2020010{i:02d}"
        old.write_text("old")
        os.utime(old, (1000 + i, 1000 + i))
    with patch(f"{MOD}.priv_read_async", AsyncMock(return_value=b"wpa=2\n")):
        assert await mgr._backup_config("admin") is True
    backups = list(mgr.backup_dir.glob("hostapd.conf.backup.*"))
    assert len(backups) == 10
    meta = [v for k, v in fake_db.store.items() if k.startswith("wifi_backup:")]
    assert meta[0]["created_by"] == "admin"
    assert not list(mgr.backup_dir.glob("*.tmp"))


async def test_backup_read_failure_returns_false(mgr, fake_db):
    mgr.hostapd_config_path.write_text("x")
    with patch(f"{MOD}.priv_read_async", AsyncMock(side_effect=OSError("denied"))):
        assert await mgr._backup_config("admin") is False
    assert list(mgr.backup_dir.iterdir()) == []


async def test_cleanup_old_backups_error_is_swallowed(mgr):
    with patch.object(type(mgr.backup_dir), "glob", side_effect=OSError("io")):
        await mgr._cleanup_old_backups(keep_count=1)
    assert mgr.backup_dir.exists()


async def test_restore_latest_backup(mgr):
    privileged = "api.infrastructure.system.privileged"
    assert await mgr._restore_latest_backup() is False

    stock = mgr.backup_dir / "hostapd.conf.backup.1"
    stock.write_text("ssid=test\n")
    assert await mgr._restore_latest_backup() is False

    good = mgr.backup_dir / "hostapd.conf.backup.2"
    good.write_text("ssid=Home\nwpa=2\n")
    os.utime(good, (5_000_000_000, 5_000_000_000))
    copy = AsyncMock()
    chmod = AsyncMock()
    with (
        patch(f"{privileged}.priv_copy_async", copy),
        patch(f"{MOD}.priv_chmod_async", chmod),
    ):
        assert await mgr._restore_latest_backup() is True
    assert copy.await_args.args == (str(good), str(mgr.hostapd_config_path))

    with patch(f"{privileged}.priv_copy_async", AsyncMock(side_effect=OSError("x"))):
        assert await mgr._restore_latest_backup() is False


async def test_get_password_for_qr(mgr):
    assert await mgr.get_password_for_qr() is None
    mgr.hostapd_config_path.write_text("x")
    with patch(f"{MOD}.priv_read_async", AsyncMock(side_effect=OSError("denied"))):
        assert await mgr.get_password_for_qr() is None
    with patch(
        f"{MOD}.priv_read_async",
        AsyncMock(return_value=b"ssid=a\n  wpa_passphrase=p=ss word1\n"),
    ):
        assert await mgr.get_password_for_qr() == "p=ss word1"
    with patch(f"{MOD}.priv_read_async", AsyncMock(return_value=b"ssid=a\n")):
        assert await mgr.get_password_for_qr() is None
    with patch(f"{MOD}.asyncio.to_thread", AsyncMock(side_effect=RuntimeError("x"))):
        assert await mgr.get_password_for_qr() is None


def test_generate_random_credentials(mgr):
    ssid, password = mgr.generate_random_credentials()
    assert ssid.startswith("GadNet-") and len(ssid) == 13
    assert len(password) == 16
    assert mgr.validate_password(password) == (True, "")
    assert not set(password) & set("01OIlo")


def test_radio_settings_from_defaults_reads_config():
    net = SimpleNamespace(
        WIFI_DEFAULT_CHANNEL_WIDTH="40",
        WIFI_DEFAULT_TX_POWER_DBM=12,
        WIFI_DEFAULT_BEACON_INTERVAL=150,
        WIFI_DEFAULT_DTIM_PERIOD=3,
        WIFI_DEFAULT_AP_MAX_INACTIVITY=600,
    )
    with patch(f"{MOD}.get_config", return_value=SimpleNamespace(network=net)):
        radio = wc.WiFiRadioSettings.from_defaults()
    assert (radio.channel_width, radio.tx_power_dbm, radio.dtim_period) == ("40", 12, 3)


def test_hostapd_confd_path_from_config(monkeypatch):
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None: "/x/hostapd" if key == "HOSTAPD_CONFD" else default,
    )
    assert wc._hostapd_confd_path() == "/x/hostapd"
