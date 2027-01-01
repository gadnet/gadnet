from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_admin_routes_a_helpers import FakeDb, make_user

from api.admin.models.requests import VMBrowseRequest, VMCommandRequest
from api.admin.routes import vm_simulator as vm
from api.core import database as database_module
from api.core.database_keys import DatabaseKeys
from api.network.dns_filter.models import ListType

ADMIN = make_user("admin1")
SRC_MAC = "AA:BB:CC:00:00:01"
DST_MAC = "AA:BB:CC:00:00:02"


def _device(mac, ip, zone, **extra):
    row = {"mac_address": mac, "ip_address": ip, "zone": zone, "name": f"dev-{zone}"}
    row.update(extra)
    return row


@pytest.fixture
def env():
    db = FakeDb()
    dns = MagicMock()
    dns.lookup_domain = AsyncMock(
        return_value=SimpleNamespace(blocked=False, source=None)
    )
    dns.list_custom_domains = AsyncMock(return_value=[])
    zm = SimpleNamespace(zones={})
    with (
        patch.object(database_module, "_db_instance", db),
        patch("api.network.dns_filter.dns_filter_manager", dns),
        patch("api.network.zones.zone_manager", zm),
    ):
        yield SimpleNamespace(db=db, dns=dns, zm=zm, sim=vm.VMSimulator())


def _store(env, row):
    env.db.store[DatabaseKeys.device_info_key(row["mac_address"])] = row
    return row


def _src(env, zone="trusted"):
    return _store(env, _device(SRC_MAC, "192.168.1.10", zone))


def _dst(env, zone="trusted"):
    return _store(env, _device(DST_MAC, "192.168.1.20", zone))


def test_no_internet_zones_from_zone_manager(env):
    env.zm.zones = {
        "isolation": SimpleNamespace(internet_access=False),
        "trusted": SimpleNamespace(internet_access=True),
    }
    assert vm._get_no_internet_default_zones() == {"isolation"}


def test_no_internet_zones_fallback(env):
    assert vm._get_no_internet_default_zones() == {
        "isolation",
        "isolated",
        "quarantine",
    }
    with patch("api.network.zones.zone_manager", object()):
        assert "quarantine" in vm._get_no_internet_default_zones()


async def test_zone_has_internet_reads_redis_then_fallback(env):
    env.db.store["network_zone:kids"] = {"internet_access": False}
    assert await env.sim._zone_has_internet("kids") is False
    assert await env.sim._zone_has_internet("trusted") is True
    assert await env.sim._zone_has_internet("isolation") is False
    env.db.get = AsyncMock(side_effect=RuntimeError("down"))
    assert await env.sim._zone_has_internet("guest") is True


async def test_device_lookup_errors_return_none(env):
    env.db.get = AsyncMock(side_effect=RuntimeError("down"))
    assert await env.sim.get_device_info(SRC_MAC) is None
    env.db.keys = AsyncMock(side_effect=RuntimeError("down"))
    assert await env.sim.find_device_by_ip("1.2.3.4") is None


async def test_find_device_by_ip(env):
    assert await env.sim.find_device_by_ip("192.168.1.20") is None
    dst = _dst(env)
    assert await env.sim.find_device_by_ip("192.168.1.20") == dst
    assert await env.sim.find_device_by_ip("192.168.1.99") is None


async def test_compatibility_with_explicit_rules(env):
    _dst(env, zone="iot")
    sim = env.sim
    assert sim.check_zone_compatibility("guest", "iot") is False
    assert await sim.check_zone_compatibility_with_rules("guest", "iot") is False
    env.db.store["connection_rule:1"] = {
        "rule_type": "allow_communication",
        "from_device": DST_MAC.lower(),
        "to_device": SRC_MAC.lower(),
        "direction": "bidirectional",
    }
    env.db.store["connection_rule:2"] = {"rule_type": "block", "active": True}
    env.db.store["connection_rule:3"] = {
        "rule_type": "allow_communication",
        "active": False,
    }
    assert (
        await sim.check_zone_compatibility_with_rules(
            "guest", "iot", src_mac=SRC_MAC, dst_ip="192.168.1.20"
        )
        is True
    )
    env.db.store["connection_rule:1"]["direction"] = "one_way"
    assert (
        await sim.check_zone_compatibility_with_rules(
            "guest", "iot", src_mac=SRC_MAC, dst_ip="192.168.1.20"
        )
        is False
    )
    env.db.mget = AsyncMock(side_effect=RuntimeError("down"))
    assert (
        await sim.check_zone_compatibility_with_rules(
            "guest", "iot", src_mac=SRC_MAC, dst_ip="192.168.1.20"
        )
        is False
    )


async def _run(env, command, zone="trusted"):
    return await env.sim.execute_command(_src(env, zone), command)


async def test_ping_unreachable_blocked_and_allowed(env):
    unreachable = await _run(env, "ping 10.9.9.9")
    assert "Destination Host Unreachable" in unreachable.output
    _dst(env, zone="admin")
    blocked = await _run(env, "ping -c 4 192.168.1.20", zone="guest")
    assert "[Zone policy: guest -> admin blocked]" in blocked.output
    with patch.object(
        env.sim, "check_zone_compatibility_with_rules", AsyncMock(return_value=True)
    ):
        same = await env.sim.simulate_ping(
            _device(SRC_MAC, "1.1.1.1", "admin"), "192.168.1.20"
        )
        cross = await env.sim.simulate_ping(
            _device(SRC_MAC, "1.1.1.1", "guest"), "192.168.1.20"
        )
    assert "4 received, 0% packet loss" in same
    assert same.count("icmp_seq=") == 4
    assert "0% packet loss" in cross


async def test_ping_usage_error(env):
    result = await _run(env, "ping -c 3")
    assert result.success is False
    assert result.error == "Usage: ping <ip_address>"


async def test_traceroute_variants(env):
    unknown = await _run(env, "traceroute 10.9.9.9")
    assert "gateway (192.168.1.1)" in unknown.output
    _dst(env, zone="admin")
    blocked = await _run(env, "traceroute 192.168.1.20", zone="guest")
    assert "blocked" in blocked.output
    with patch.object(
        env.sim, "check_zone_compatibility_with_rules", AsyncMock(return_value=True)
    ):
        same = await env.sim.simulate_traceroute(
            _device(SRC_MAC, "192.168.1.10", "admin"), "192.168.1.20"
        )
        cross = await env.sim.simulate_traceroute(
            _device(SRC_MAC, "192.168.1.10", "guest"), "192.168.1.20"
        )
    assert " 1  192.168.1.20 (192.168.1.20)" in same
    assert " 2  192.168.1.20" in cross
    assert "gateway (192.168.1.1)" in cross


@pytest.mark.parametrize("cmd", ["nslookup", "dig"])
async def test_dns_commands_blocked_allowed_and_failing(env, cmd):
    allowed = await _run(env, f"{cmd} example.com")
    assert allowed.success is True
    assert "example.com" in allowed.output
    assert "blocked" not in allowed.output
    env.dns.lookup_domain.return_value = SimpleNamespace(blocked=True, source="ads")
    blocked = await _run(env, f"{cmd} ads.example")
    assert "[DNS filter: blocked by ads]" in blocked.output
    env.dns.lookup_domain.side_effect = RuntimeError("unbound")
    degraded = await _run(env, f"{cmd} example.com")
    assert degraded.success is True
    assert "REFUSED" not in degraded.output
    usage = await _run(env, cmd)
    assert usage.error == f"Usage: {cmd} <domain>"


async def test_curl_paths(env):
    ok = await _run(env, "curl https://example.com/x")
    assert "<title>example.com</title>" in ok.output
    no_net = await _run(env, "curl example.com", zone="isolation")
    assert "[Zone policy: isolation has no internet access]" in no_net.output
    env.dns.lookup_domain.return_value = SimpleNamespace(blocked=True, source=None)
    blocked = await _run(env, "curl example.com")
    assert "[DNS filter: blocked by policy]" in blocked.output
    env.dns.lookup_domain.side_effect = RuntimeError("x")
    degraded = await _run(env, "curl example.com")
    assert "<!DOCTYPE html>" in degraded.output
    bad = await env.sim.simulate_curl(
        _device(SRC_MAC, "1.1.1.1", "trusted"), "http://[::1"
    )
    assert bad.startswith("curl: (6) Could not resolve host")
    assert (await _run(env, "curl")).error == "Usage: curl <url>"


async def test_misc_commands_and_rejections(env):
    helped = await _run(env, "help")
    assert "Available commands" in helped.output
    assert (await _run(env, "clear")).output == ""
    who = await _run(env, "whoami")
    assert "Zone:       trusted" in who.output
    wifi = _store(
        env, _device(SRC_MAC, "192.168.1.10", "trusted", connection_type="wifi")
    )
    ifc = await env.sim.execute_command(wifi, "ifconfig")
    assert ifc.output.startswith("wlan0:")
    assert "broadcast 192.168.1.255" in ifc.output
    eth = await _run(env, "ifconfig")
    assert eth.output.startswith("eth0:")
    assert (await _run(env, "rm -rf /")).error.startswith("Unknown command: rm")
    assert (await _run(env, "   ")).error == "Empty command"
    assert (await _run(env, "ping 1.1.1.1; ls")).error.startswith("Blocked character")
    assert (await _run(env, "traceroute")).error == "Usage: traceroute <ip_address>"
    with patch.object(
        env.sim, "simulate_ping", AsyncMock(side_effect=RuntimeError("x"))
    ):
        failed = await _run(env, "ping 1.1.1.1")
    assert failed.error == "Simulation error: x"


async def test_check_url_paths(env):
    dev = _device(SRC_MAC, "1.1.1.1", "trusted")
    ok = await env.sim.check_url(dev, "example.com")
    assert ok.accessible is True
    assert ok.domain == "example.com"
    isolated = await env.sim.check_url(_device(SRC_MAC, "1.1.1.1", "isolated"), "a.com")
    assert isolated.blocked_by == "zone_policy"
    env.db.store["network_zone:isolation"] = {
        "zone_id": "isolation",
        "internet_access": False,
    }
    canonical = await env.sim.check_url(
        _device(SRC_MAC, "1.1.1.1", "isolation"), "a.com"
    )
    assert not canonical.accessible and canonical.blocked_by == "zone_policy"
    env.db.store["network_zone:kids"] = {"zone_id": "kids", "internet_access": False}
    custom = await env.sim.check_url(_device(SRC_MAC, "1.1.1.1", "kids"), "a.com")
    assert not custom.accessible and custom.blocked_by == "zone_policy"
    env.dns.lookup_domain.return_value = SimpleNamespace(blocked=True, source="kids")
    blocked = await env.sim.check_url(dev, "https://bad.example/")
    assert blocked.blocked_by == "dns_filter"
    assert blocked.reason == "Blocked by DNS filter: kids"
    env.dns.lookup_domain.side_effect = RuntimeError("x")
    unknown = await env.sim.check_url(dev, "a.com")
    assert not unknown.accessible and unknown.blocked_by == "dns_unavailable"
    invalid = await env.sim.check_url(dev, "http://[::1")
    assert invalid.blocked_by == "invalid_url"
    unsupported = await env.sim.check_url(dev, "ftp://example.com")
    assert unsupported.blocked_by == "invalid_url"


def test_extract_resource_domains(env):
    html = """
    <script src="https://cdn.example.net/app.js"></script>
    <link href="//fonts.example.org/f.woff2">
    <img src="https://img.example.com/a.PNG">
    <a href="https://main.example/page">self</a>
    <a href="/relative">rel</a>
    <a href="mailto:x@y">m</a>
    <img src="data:image/png;base64,AAAA">
    <script src="https://cdn.example.net/other.js"></script>
    <iframe src="https://track.example/x"></iframe>
    <a href="http://[::1">broken</a>
    """
    domains = env.sim._extract_resource_domains(
        html, "https://main.example", "main.example"
    )
    assert domains == {
        "cdn.example.net": "script",
        "fonts.example.org": "font",
        "img.example.com": "image",
        "track.example": "other",
    }
    many = "".join(f'<img src="https://h{i}.example/x.gif">' for i in range(60))
    assert len(env.sim._extract_resource_domains(many, "", "main.example")) == 50


class _FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self.content_type = "text/html"
        self.charset = "utf-8"
        self.headers = {}
        self._body = body
        self.content = self

    async def iter_chunked(self, size):
        yield self._body.encode("utf-8")

    async def text(self, errors="strict"):
        return self._body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeSession:
    response: _FakeResponse | None = None
    raise_on_get: Exception | None = None
    calls: list = []

    def __init__(self, connector=None):
        self.connector = connector

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def get(self, url, **kwargs):
        type(self).calls.append((url, kwargs))
        if self.raise_on_get:
            raise self.raise_on_get
        return self.response


@pytest.fixture
def fetch():
    _FakeSession.response = None
    _FakeSession.raise_on_get = None
    _FakeSession.calls = []
    with (
        patch.object(vm, "validate_and_pin", return_value={"pinned": True}) as pin,
        patch.object(vm, "make_pinned_aiohttp_connector", return_value="conn"),
        patch("aiohttp.ClientSession", _FakeSession),
    ):
        yield SimpleNamespace(session=_FakeSession, pin=pin)


async def test_check_page_resources_classifies_domains(env, fetch):
    fetch.session.response = _FakeResponse(
        200,
        '<script src="https://ads.example/a.js"></script>'
        '<img src="https://img.example/b.png">'
        '<link href="https://err.example/c.css">',
    )

    async def _lookup(domain, zone, uuid):
        if domain == "err.example":
            raise RuntimeError("lookup failed")
        return SimpleNamespace(blocked=domain == "ads.example", source=None)

    env.dns.lookup_domain = AsyncMock(side_effect=_lookup)
    dev = _device(SRC_MAC, "1.1.1.1", "trusted")
    result = await env.sim.check_page_resources(dev, "news.example")
    assert result.total == 3
    assert result.blocked == 1
    assert [r.domain for r in result.resources] == [
        "ads.example",
        "err.example",
        "img.example",
    ]
    assert result.resources[0].blocked_by == "dns_filter: policy"
    url, kwargs = fetch.session.calls[0]
    assert url == "https://news.example"
    assert kwargs["allow_redirects"] is False
    assert "ssl" not in kwargs


@pytest.mark.parametrize(
    ("setup", "expected"),
    [
        ("ssrf", "blocked_ssrf"),
        ("status", "fetch_failed"),
        ("raise", "fetch_failed"),
        ("empty", "no_external_domains"),
    ],
)
async def test_check_page_resources_failure_statuses(env, fetch, setup, expected):
    if setup == "ssrf":
        fetch.pin.return_value = None
    elif setup == "status":
        fetch.session.response = _FakeResponse(404, "")
    elif setup == "raise":
        fetch.session.raise_on_get = OSError("refused")
    else:
        fetch.session.response = _FakeResponse(200, "<p>no resources</p>")
    dev = _device(SRC_MAC, "1.1.1.1", "trusted")
    result = await env.sim.check_page_resources(dev, "https://site.example")
    assert result.status == expected
    assert result.total == 0


async def test_check_page_resources_tls_failure_is_fetch_failed(env, fetch):
    import aiohttp

    fetch.session.raise_on_get = aiohttp.ClientSSLError(
        SimpleNamespace(ssl=True, host="site.example", port=443), OSError("bad cert")
    )
    dev = _device(SRC_MAC, "1.1.1.1", "trusted")
    result = await env.sim.check_page_resources(dev, "https://site.example")
    assert result.status == "fetch_failed"


async def test_check_page_resources_invalid_urls(env):
    dev = _device(SRC_MAC, "1.1.1.1", "trusted")
    assert (await env.sim.check_page_resources(dev, "http://[::1")).status == (
        "invalid_url"
    )
    assert (await env.sim.check_page_resources(dev, "https://")).status == "invalid_url"


async def test_terminal_and_browser_routes(env):
    with patch.object(vm, "_simulator", env.sim):
        missing = await vm.vm_terminal_execute(
            VMCommandRequest(device_mac=SRC_MAC, command="whoami"), current_user=ADMIN
        )
        assert missing.success is False
        assert "not found" in missing.error
        _src(env)
        found = await vm.vm_terminal_execute(
            VMCommandRequest(device_mac=SRC_MAC, command="whoami"), current_user=ADMIN
        )
        assert found.success is True
        assert found.device_mac == SRC_MAC
        browse = await vm.vm_browser_check(
            VMBrowseRequest(device_mac=SRC_MAC, url="example.com"), current_user=ADMIN
        )
        assert browse.accessible is True
        absent = await vm.vm_browser_check(
            VMBrowseRequest(device_mac=DST_MAC, url="example.com"), current_user=ADMIN
        )
        assert absent.blocked_by == "device_not_found"
        no_dev = await vm.vm_browser_check_resources(
            VMBrowseRequest(device_mac=DST_MAC, url="example.com"), current_user=ADMIN
        )
        assert no_dev.total == 0
        with patch.object(
            env.sim,
            "check_page_resources",
            AsyncMock(
                return_value=vm.VMBrowseResourcesResponse(url="u", device_mac=SRC_MAC)
            ),
        ) as scan:
            await vm.vm_browser_check_resources(
                VMBrowseRequest(device_mac=SRC_MAC, url="example.com"),
                current_user=ADMIN,
            )
        scan.assert_awaited_once()


async def test_device_info_route(env):
    with patch.object(vm, "_simulator", env.sim):
        assert (await vm.vm_device_info("not-a-mac", current_user=ADMIN)).name in (
            None,
            "",
            "Unknown",
        )
        unknown = await vm.vm_device_info(SRC_MAC, current_user=ADMIN)
        assert unknown.mac_address == SRC_MAC
        _store(
            env,
            _device(
                SRC_MAC, "192.168.1.10", "iot", name=None, hostname="cam", online=True
            ),
        )
        info = await vm.vm_device_info(SRC_MAC, current_user=ADMIN)
    assert info.name == "cam"
    assert info.zone == "iot"
    assert info.online is True


async def test_zone_compatibility_route_and_compute(env):
    env.db.sets["index:network_zone"] = {b"network_zone:kids", "network_zone:guest"}
    env.db.store["network_zone:kids"] = {
        "zone_id": "kids",
        "internet_access": False,
        "inter_zone_access": {"trusted": True},
    }
    env.db.store["network_zone:guest"] = {"zone_id": "guest"}
    env.dns.list_custom_domains.return_value = [
        SimpleNamespace(
            domain="ads.example", list_type=ListType.BLACKLIST, zone_id=None
        ),
        SimpleNamespace(domain="school.example", list_type="whitelist", zone_id="kids"),
    ]
    cache = MagicMock()

    async def _get_or_compute(key, compute_fn, ttl, tags):
        return await compute_fn()

    cache.get_or_compute = _get_or_compute
    with patch("api.cache.advanced_cache.advanced_cache", cache):
        result = await vm.vm_zone_compatibility(current_user=ADMIN)
    assert result.zone_compatibility["kids,trusted"] is True
    assert "kids" in result.zones_no_internet
    assert "isolation" in result.zones_no_internet
    assert result.whitelisted_domains_by_zone == {"kids": ["school.example"]}
    assert "ads.example" in result.blocked_domains_by_zone["kids"]
    assert "ads.example" in result.blocked_domains_by_zone["trusted"]


async def test_compute_zone_compatibility_fallbacks(env):
    env.db.store["network_zone:iot"] = {"zone_id": "iot", "internet_access": True}
    payload = await vm._compute_zone_compatibility()
    assert sorted(payload["zones_no_internet"]) == [
        "isolated",
        "isolation",
        "quarantine",
    ]
    env.db.smembers = AsyncMock(side_effect=RuntimeError("down"))
    env.dns.list_custom_domains.side_effect = RuntimeError("dns down")
    failed = await vm._compute_zone_compatibility()
    assert failed["zones_no_internet"] == ["isolated", "isolation", "quarantine"]
    assert failed["blocked_domains_by_zone"] == {}
