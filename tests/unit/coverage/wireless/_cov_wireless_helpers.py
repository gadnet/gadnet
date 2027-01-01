from __future__ import annotations

import fnmatch
from typing import Any


class FakeDb:

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.sets: dict[str, set] = {}
        self.expires: dict[str, int] = {}

    async def get(self, key, default=None, **_kw):
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, **_kw):
        self.store[key] = value
        if expire is not None:
            self.expires[key] = expire
        return True

    async def setex(self, key, ttl, value):
        self.store[key] = value
        self.expires[key] = ttl
        return True

    async def delete(self, *keys):
        removed = 0
        for key in keys:
            if self.store.pop(key, None) is not None:
                removed += 1
        return removed

    async def exists(self, key):
        return key in self.store

    async def keys(self, pattern="*", **_kw):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def count_keys(self, pattern="*", **_kw):
        return len(await self.keys(pattern))

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def incr(self, key, amount=1):
        self.store[key] = int(self.store.get(key, 0)) + amount
        return self.store[key]

    async def expire(self, key, ttl):
        self.expires[key] = ttl
        return key in self.store

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)


class RaisingDb:

    def __getattr__(self, name):
        async def _boom(*_a, **_kw):
            raise RuntimeError(f"db.{name} unavailable")

        return _boom


class FakeConfPath:

    def __init__(self, path, modes=(0o100600,), exists=True):
        self._path = path
        self._modes = list(modes)
        self._exists = exists

    def exists(self):
        return self._exists

    def stat(self):
        mode = self._modes.pop(0) if len(self._modes) > 1 else self._modes[0]

        class _St:
            st_mode = mode

        return _St()

    def with_suffix(self, suffix):
        return self._path.with_suffix(suffix)

    def __str__(self):
        return str(self._path)

    def __fspath__(self):
        return str(self._path)


class Runner:

    def __init__(self, rules=None, default=(0, b"", b"")):
        self.calls: list[list[str]] = []
        self.rules = list(rules or [])
        self.default = default

    async def __call__(self, argv, timeout=None, **_kw):
        self.calls.append([str(a) for a in argv])
        joined = " ".join(str(a) for a in argv)
        for needle, answer in self.rules:
            if needle in joined:
                if isinstance(answer, BaseException):
                    raise answer
                if isinstance(answer, list):
                    return answer.pop(0) if len(answer) > 1 else answer[0]
                return answer
        return self.default

    def ran(self, needle: str) -> bool:
        return any(needle in " ".join(c) for c in self.calls)


def build_wifi_manager(tmp_path, monkeypatch):
    import importlib

    wc = importlib.import_module("api.network.wireless.wifi_config")
    monkeypatch.chdir(tmp_path)
    mgr = wc.WiFiConfigManager()
    mgr.hostapd_config_path = tmp_path / "hostapd.conf"
    mgr.backup_dir = tmp_path / "backups"
    mgr.backup_dir.mkdir(exist_ok=True)
    mgr.config_dir = tmp_path / "config"
    return mgr


HOSTAPD_TEXT = """# gadnet-security-mode=wpa2_wpa3
# gadnet-channel-width=auto
# gadnet-pmf-mode=optional
# gadnet-tx-power-dbm=17
# plain comment
interface=wlan0
ssid=HomeNet
wpa=2
wpa_passphrase=supersecret123
wpa_key_mgmt=WPA-PSK
channel=6
ignore_broadcast_ssid=1
max_num_sta=500
country_code=DE
wmm_enabled=0
beacon_int=200
dtim_period=junk
supported_rates=60 90 120
ieee80211ax=1
"""


class OsProxy:

    def __init__(self, exists=None, listdir=None, kill=None, **extra):
        import os as _os

        self._os = _os
        self._exists = exists
        self._listdir = listdir
        self._kill = kill
        self._extra = extra
        outer = self

        class _PathProxy:
            def __getattr__(self, name):
                if name == "exists" and outer._exists is not None:
                    return outer._exists
                return getattr(_os.path, name)

        self.path = _PathProxy()

    def __getattr__(self, name):
        if name == "listdir" and self._listdir is not None:
            return self._listdir
        if name == "kill" and self._kill is not None:
            return self._kill
        if name in self._extra:
            return self._extra[name]
        return getattr(self._os, name)


def build_setup_manager(tmp_path, monkeypatch):
    import importlib

    sa = importlib.import_module("api.network.wireless.setup_ap")
    monkeypatch.chdir(tmp_path)
    mgr = sa.SetupAPManager()
    mgr.config_dir = tmp_path / "etc-gadnet"
    mgr.config_dir.mkdir(exist_ok=True)
    mgr.scripts_dir = tmp_path / "scripts"
    mgr.hostapd_config_path = tmp_path / "hostapd-setup.conf"
    mgr.dnsmasq_setup_config = mgr.config_dir / "dnsmasq-setup.conf"
    mgr.setup_ap_cert_path = mgr.config_dir / "certs" / "setup-ap.pem"
    mgr.setup_ap_key_path = mgr.config_dir / "certs" / "setup-ap.key"
    return mgr
