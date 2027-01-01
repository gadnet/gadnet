import asyncio
import copy
import io
import ipaddress
import json
import re
import zipfile
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException, UploadFile

from api.network import geoblock_manager as gb
from api.network.netfilter import names, nft


class NftState:
    def __init__(self):
        self.sets = {}
        self.rules = []
        self.hooked = True
        self.fail = None
        self.scripts = []

    async def __call__(self, op, args, stdin):
        if op == "nft_apply":
            script = stdin.decode()
            self.scripts.append(script)
            if self.fail and self.fail in script:
                raise nft.NftError("simulated kernel failure")
            sets, rules = copy.deepcopy(self.sets), copy.deepcopy(self.rules)
            for line in script.splitlines():
                if line.startswith("add set "):
                    name = line.split()[4]
                    sets.setdefault(name, [])
                elif line.startswith("flush set "):
                    sets[line.split()[4]] = []
                elif line.startswith("add element "):
                    sets[line.split()[4]].extend(
                        line.split("{ ")[1].split(" }")[0].split(", ")
                    )
                elif line.startswith("flush chain "):
                    rules = []
                elif line.startswith("add rule "):
                    match = re.search(r"(ip6?) ([ds])addr @(\w+) counter drop", line)
                    assert match, line
                    protocol, flow, name = match.groups()
                    assert name in sets
                    rules.append(
                        {
                            "protocol": protocol,
                            "flow": "dst" if flow == "d" else "src",
                            "set": name,
                            "packets": 0,
                            "bytes": 0,
                        }
                    )
            self.sets, self.rules = sets, rules
            return b""
        if self.fail == "read":
            raise nft.NftError("simulated listing failure")
        if args[:1] == ["set"]:
            name = args[-1]
            return json.dumps(
                {
                    "nftables": [
                        {
                            "set": {
                                "name": name,
                                "type": "ipv6_addr" if "_V6" in name else "ipv4_addr",
                                "elem": self.sets.get(name, []),
                            }
                        }
                    ]
                }
            ).encode()
        if args[-1] == "forward":
            entries = (
                [{"rule": {"expr": [{"jump": {"target": names.GEOBLOCK}}]}}]
                if self.hooked
                else []
            )
        else:
            entries = [
                {
                    "rule": {
                        "family": "inet",
                        "table": names.TABLE,
                        "chain": names.GEOBLOCK,
                        "expr": [
                            {
                                "match": {
                                    "op": "==",
                                    "left": {
                                        "payload": {
                                            "protocol": r["protocol"],
                                            "field": (
                                                "daddr"
                                                if r["flow"] == "dst"
                                                else "saddr"
                                            ),
                                        }
                                    },
                                    "right": "@" + r["set"],
                                }
                            },
                            {"counter": {"packets": r["packets"], "bytes": r["bytes"]}},
                            {"drop": None},
                        ],
                    }
                }
                for r in self.rules
            ]
        return json.dumps({"nftables": entries}).encode()

    def packet(self, src, dst):
        for rule in self.rules if self.hooked else []:
            addr = ipaddress.ip_address(dst if rule["flow"] == "dst" else src)
            if any(addr in ipaddress.ip_network(net) for net in self.sets[rule["set"]]):
                rule["packets"] += 1
                rule["bytes"] += 64
                return "drop"
        return "return"


@pytest.fixture
def live(tmp_path, monkeypatch):
    (tmp_path / "locations").write_text("geoname_id,country_iso_code\n1,RU\n2,US\n")
    (tmp_path / "v4").write_text("network,geoname_id\n5.5.0.0/16,1\n8.8.8.0/24,2\n")
    (tmp_path / "v6").write_text("network,geoname_id\n2a01::/32,1\n2001:4860::/32,2\n")
    cfg = SimpleNamespace(
        GEOBLOCK_ENABLED=True,
        GEOBLOCK_COUNTRIES="RU",
        GEOBLOCK_DIRECTION="both",
        GEOBLOCK_CHAIN=names.GEOBLOCK,
        GEOBLOCK_LOCATIONS_CSV_PATH=str(tmp_path / "locations"),
        GEOBLOCK_BLOCKS_V4_CSV_PATH=str(tmp_path / "v4"),
        GEOBLOCK_BLOCKS_V6_CSV_PATH=str(tmp_path / "v6"),
    )
    manager = gb.GeoBlockManager()
    monkeypatch.setattr(manager, "_cfg", lambda: cfg)
    overrides = {}
    monkeypatch.setattr(gb, "country_directions", lambda: overrides)

    state = NftState()
    nft.set_runner(state)
    yield SimpleNamespace(
        manager=manager, cfg=cfg, state=state, overrides=overrides, path=tmp_path
    )
    nft.set_runner(None)


@pytest.mark.parametrize(
    "family,local,remote",
    [
        ("ipv4", "192.168.1.2", "5.5.1.2"),
        ("ipv6", "fd00::2", "2a01::2"),
    ],
)
async def test_direction_changes_block_and_unblock_packets(live, family, local, remote):
    for direction, outbound, inbound in [
        ("both", "drop", "drop"),
        ("dst", "drop", "return"),
        ("src", "return", "drop"),
        ("none", "return", "return"),
        ("both", "drop", "drop"),
    ]:
        live.overrides["RU"] = direction
        result = await live.manager.apply_geoblock()
        assert not result.get("error")
        assert live.state.packet(local, remote) == outbound
        assert live.state.packet(remote, local) == inbound
        status = await live.manager.firewall_status()
        assert status["available"] and status["matches_config"]
        assert status["active"] == (direction != "none")
        if direction != "none":
            assert any(
                r["family"] == family and r["packets"] > 0 for r in status["rules"]
            )


async def test_disable_empty_list_and_reenable(live):
    await live.manager.apply_geoblock()
    live.cfg.GEOBLOCK_ENABLED = False
    await live.manager.apply_geoblock()
    assert live.state.packet("192.168.1.2", "5.5.1.2") == "return"
    assert (await live.manager.firewall_status())["matches_config"]
    live.cfg.GEOBLOCK_ENABLED = True
    await live.manager.apply_geoblock()
    assert live.state.packet("192.168.1.2", "5.5.1.2") == "drop"
    live.cfg.GEOBLOCK_COUNTRIES = ""
    await live.manager.apply_geoblock()
    assert not live.state.rules


@pytest.mark.parametrize("failure", ["add set", "add element", "add rule"])
async def test_failed_transaction_preserves_both_families_and_directions(live, failure):
    await live.manager.apply_geoblock()
    old = copy.deepcopy((live.state.sets, live.state.rules))
    live.overrides["RU"] = "src"
    live.state.fail = failure
    result = await live.manager.apply_geoblock()
    assert result["reason"] == "apply_failed"
    assert (live.state.sets, live.state.rules) == old
    assert live.state.packet("192.168.1.2", "5.5.1.2") == "drop"
    assert live.state.packet("fd00::2", "2a01::2") == "drop"
    assert not (await live.manager.firewall_status())["matches_config"]
    live.state.fail = None
    assert (await live.manager.apply_geoblock())["applied"]
    assert live.state.packet("192.168.1.2", "5.5.1.2") == "return"
    assert (await live.manager.firewall_status())["matches_config"]


@pytest.mark.parametrize("damage", ["missing", "empty", "missing_v6", "bad_header"])
async def test_damaged_database_does_not_release_existing_blocks(live, damage):
    await live.manager.apply_geoblock()
    old = copy.deepcopy((live.state.sets, live.state.rules))
    if damage == "missing":
        (live.path / "locations").unlink()
    elif damage == "missing_v6":
        (live.path / "v6").unlink()
    else:
        (live.path / "v4").write_text(
            "network,geoname_id\n" if damage == "empty" else "bad,header\n"
        )
    result = await live.manager.apply_geoblock()
    assert result.get("error")
    assert (live.state.sets, live.state.rules) == old


async def test_failed_disable_is_reported_and_retry_releases_blocks(live):
    await live.manager.apply_geoblock()
    live.cfg.GEOBLOCK_ENABLED = False
    live.state.fail = "flush chain"
    assert (await live.manager.apply_geoblock()).get("error")
    status = await live.manager.firewall_status()
    assert status["active"] and not status["matches_config"]
    live.state.fail = None
    await live.manager.apply_geoblock()
    status = await live.manager.firewall_status()
    assert not status["active"] and status["matches_config"]


async def test_status_detects_kernel_drift_and_read_failures(live):
    await live.manager.apply_geoblock()
    assert (await live.manager.firewall_status())["matches_config"]
    live.state.hooked = False
    assert not (await live.manager.firewall_status())["matches_config"]
    live.state.hooked = True
    live.state.sets["G_GEO_RU_V6"] = []
    assert not (await live.manager.firewall_status())["matches_config"]
    live.state.fail = "read"
    status = await live.manager.firewall_status()
    assert not status["available"] and status["active"] is None
    assert status["packets"] is None


async def test_status_detects_changed_nonempty_ranges(live):
    await live.manager.apply_geoblock()
    live.state.sets["G_GEO_RU_V4"] = ["8.8.8.0/24"]
    status = await live.manager.firewall_status()
    assert status["active"] and not status["matches_config"]
    assert any(r["ranges_match"] is False for r in status["rules"])


def test_range_signatures_allow_kernel_interval_merging():
    signature = gb._coverage_signature(["5.5.0.0/24"])
    assert signature == gb._coverage_signature(["5.5.0.0/25", "5.5.0.128/25"])
    assert signature == gb._coverage_signature(["5.5.0.0-5.5.0.255"])


async def test_new_database_changes_ranges_on_apply(live):
    await live.manager.apply_geoblock()
    (live.path / "v4").write_text("network,geoname_id\n9.9.9.0/24,1\n")
    live.manager.invalidate_cache()
    await live.manager.apply_geoblock()
    assert live.state.packet("192.168.1.2", "5.5.1.2") == "return"
    assert live.state.packet("192.168.1.2", "9.9.9.9") == "drop"


async def test_country_removal_releases_only_removed_country(live):
    live.cfg.GEOBLOCK_COUNTRIES = "RU,US"
    await live.manager.apply_geoblock()
    live.cfg.GEOBLOCK_COUNTRIES = "US"
    await live.manager.apply_geoblock()
    assert live.state.packet("192.168.1.2", "5.5.1.2") == "return"
    assert live.state.packet("192.168.1.2", "8.8.8.8") == "drop"


async def test_apply_operations_are_serialized(live):
    entered = asyncio.Event()
    release = asyncio.Event()
    original = live.state.__call__
    writes = 0

    async def runner(op, args, stdin):
        nonlocal writes
        if op == "nft_apply":
            writes += 1
            if writes == 1:
                entered.set()
                await release.wait()
        return await original(op, args, stdin)

    nft.set_runner(runner)
    first = asyncio.create_task(live.manager.apply_geoblock())
    await entered.wait()
    second = asyncio.create_task(live.manager.apply_geoblock())
    await asyncio.sleep(0)
    assert writes == 1
    release.set()
    await asyncio.gather(first, second)
    assert writes == 2


@pytest.fixture
def admin_api(live, monkeypatch):
    from api.admin.routes import geoip
    from api.core import admin_state, config
    from api.infrastructure.logging.audit_logger import audit_logger

    monkeypatch.setattr(gb, "geoblock_manager", live.manager)
    monkeypatch.setattr(config, "get_config", lambda: SimpleNamespace(network=live.cfg))
    monkeypatch.setattr(
        admin_state, "is_admin_configured", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(audit_logger, "log_security_event", AsyncMock())
    written = {}

    def persist(key, value):
        written[key] = value
        if key == "GEOBLOCK_COUNTRY_DIRECTIONS":
            live.overrides.clear()
            live.overrides.update(
                entry.split(":") for entry in value.split(",") if entry
            )

    monkeypatch.setattr(
        config,
        "_set_system_values",
        lambda values: [persist(k, v) for k, v in values.items()],
    )
    return SimpleNamespace(
        routes=geoip,
        written=written,
        user=SimpleNamespace(username="admin", roles=["admin"], is_admin=True),
    )


async def test_admin_save_applies_direction_and_unblock_without_restart(
    live, admin_api
):
    api = admin_api.routes
    body = api.GeoBlockConfigRequest(
        enabled=True, countries=["RU"], country_directions={"RU": "dst"}
    )
    response = await api.update_geoblock_config(body=body, current_user=admin_api.user)
    assert response["data"]["firewall"]["matches_config"]
    assert live.state.packet("192.168.1.2", "5.5.1.2") == "drop"
    assert live.state.packet("5.5.1.2", "192.168.1.2") == "return"
    body.country_directions = {"RU": "none"}
    response = await api.update_geoblock_config(body=body, current_user=admin_api.user)
    assert response["data"]["firewall"]["matches_config"]
    assert not response["data"]["firewall"]["active"]
    assert live.state.packet("192.168.1.2", "5.5.1.2") == "return"
    assert admin_api.written["GEOBLOCK_COUNTRY_DIRECTIONS"] == "RU:none"


async def test_admin_csv_upload_rebuilds_active_ranges_immediately(live, admin_api):
    await live.manager.apply_geoblock()
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(
            "GeoLite2-Country-Blocks-IPv4.csv", "network,geoname_id\n9.9.9.0/24,1\n"
        )
        zf.writestr(
            "GeoLite2-Country-Blocks-IPv6.csv", "network,geoname_id\n2a01::/32,1\n"
        )
        zf.writestr(
            "GeoLite2-Country-Locations-en.csv", "geoname_id,country_iso_code\n1,RU\n"
        )
    response = await admin_api.routes.upload_geoblock_csv(
        file=UploadFile(filename="GeoLite2.zip", file=io.BytesIO(archive.getvalue())),
        current_user=admin_api.user,
    )
    assert response["data"]["firewall"]["matches_config"]
    assert live.state.packet("192.168.1.2", "5.5.1.2") == "return"
    assert live.state.packet("192.168.1.2", "9.9.9.9") == "drop"


async def test_admin_failed_disable_returns_error_and_actual_active_state(
    live, admin_api
):
    await live.manager.apply_geoblock()
    live.state.fail = "flush chain"
    with pytest.raises(HTTPException) as exc:
        await admin_api.routes.update_geoblock_config(
            body=admin_api.routes.GeoBlockConfigRequest(
                enabled=False, countries=["RU"]
            ),
            current_user=admin_api.user,
        )
    assert exc.value.status_code == 500
    response = await admin_api.routes.get_geoblock_status(current_user=admin_api.user)
    assert response["data"]["firewall"]["active"]
    assert not response["data"]["firewall"]["matches_config"]
    assert not response["data"]["enabled"]
