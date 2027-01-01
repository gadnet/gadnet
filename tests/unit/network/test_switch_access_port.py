from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

import api.admin.routes.switch as sw
from api.network.switch import orchestrator
from api.network.switch.base_driver import SwitchReadError
from api.network.switch.drivers.tplink_easy_smart import TPLinkEasySmartDriver


def _initial_vlans() -> dict[int, list]:
    return {1: ["Default", 1, 1, 1, 1, 1], 30: ["IoT", 2, 0, 0, 0, 0]}


class _Resp:
    def __init__(self, status: int, body: str = "") -> None:
        self.status = status
        self._body = body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def text(self) -> str:
        return self._body


class _Session:

    def __init__(self, refuse: set[str] | None = None) -> None:
        self.posts: list[tuple[str, dict]] = []
        self.refuse = refuse or set()
        self.vlans = _initial_vlans()
        self.expired = 0

    def _page(self) -> str:
        rows = ", ".join(
            "[" + ", ".join([str(vid), f'"{row[0]}"', *map(str, row[1:])]) + "]"
            for vid, row in sorted(self.vlans.items())
        )
        return f"<script>\nvar vlanData = [ {rows} ];\n</script>"

    def get(self, url, **_kw):
        if self.expired:
            self.expired -= 1
            return _Resp(200, '<form action="/logon.cgi"><input type="password">')
        return _Resp(200, self._page())

    def post(self, url, data=None, **_kw):
        page = url.rsplit("/", 1)[-1]
        data = dict(data or {})
        self.posts.append((page, data))
        key = page
        if page == "Vlan8021QRpm.htm":
            key = f"{page}:{data['vlanId']}:{data.get('port3')}"
        if key in self.refuse or page in self.refuse:
            return _Resp(500)
        if page == "Vlan8021QRpm.htm":
            vid = int(data["vlanId"])
            if "delVlan" in data:
                self.vlans.pop(vid, None)
            else:
                self.vlans[vid] = [data.get("vlanName", "")] + [
                    int(data[f"port{p}"]) for p in range(1, 6)
                ]
        return _Resp(200, "")


def _driver(session: _Session) -> TPLinkEasySmartDriver:
    driver = TPLinkEasySmartDriver()
    driver._session = session  # type: ignore[assignment]
    driver._ip = "switch"
    driver._ports = 5
    return driver


async def test_access_port_gets_pvid_and_leaves_vlan_1() -> None:
    session = _Session()
    assert await _driver(session).set_access_port(3, 30) is True

    assert [
        (p, d.get("vlanId"), d.get("port3"), d.get("pvid")) for p, d in session.posts
    ] == [
        ("Vlan8021QRpm.htm", "30", "1", None),
        ("QVlanPvidRpm.htm", None, None, "30"),
        ("Vlan8021QRpm.htm", "1", "0", None),
    ]
    assert session.posts[1][1]["pbm"] == str(1 << 2)
    assert session.posts[0][1]["port1"] == "2"
    assert session.posts[2][1]["port1"] == "1"


async def test_refused_pvid_puts_the_membership_back() -> None:
    session = _Session(refuse={"QVlanPvidRpm.htm"})
    assert await _driver(session).set_access_port(3, 30) is False

    assert [(p, d.get("vlanId"), d.get("port3")) for p, d in session.posts] == [
        ("Vlan8021QRpm.htm", "30", "1"),
        ("QVlanPvidRpm.htm", None, None),
        ("Vlan8021QRpm.htm", "30", "0"),
    ]


async def test_port_left_in_vlan_1_is_reported() -> None:
    session = _Session(refuse={"Vlan8021QRpm.htm:1:0"})
    assert await _driver(session).set_access_port(3, 30) is False


async def test_unknown_vlan_writes_nothing() -> None:
    session = _Session()
    assert await _driver(session).set_access_port(3, 40) is False
    assert session.posts == []


async def test_membership_write_is_read_back() -> None:
    session = _Session()
    driver = _driver(session)
    session.post = lambda url, data=None, **_kw: (  # type: ignore[method-assign]
        session.posts.append((url, dict(data or {}))) or _Resp(200, "")
    )
    assert await driver.set_port_vlan(3, 30, tagged=False) is False


async def test_expired_session_signs_in_again_once(monkeypatch) -> None:
    session = _Session()
    driver = _driver(session)
    driver._username, driver._password = "admin", "pw"
    logins: list[int] = []

    async def login() -> bool:
        logins.append(1)
        return True

    monkeypatch.setattr(driver, "_login", login)
    session.expired = 1
    vlans = await driver.get_vlans()
    assert {v.vlan_id for v in vlans} == {1, 30} and logins == [1]

    session.expired = 5
    with pytest.raises(SwitchReadError):
        await driver.get_vlans()


async def test_no_vlan_table_is_an_error_not_an_empty_switch() -> None:
    session = _Session()
    session.vlans = {}
    with pytest.raises(SwitchReadError):
        await _driver(session).get_vlans()


async def test_create_vlan_tags_only_the_given_uplink() -> None:
    session = _Session()
    assert await _driver(session).create_vlan(40, "Guest", tagged_ports=[4]) is True
    assert session.vlans[40] == ["Guest", 0, 0, 0, 2, 0]


async def test_remove_port_vlan_and_pvid() -> None:
    session = _Session()
    driver = _driver(session)
    assert await driver.remove_port_vlan(1, 30) is True
    assert session.vlans[30][1] == 0
    posts = len(session.posts)
    assert await driver.remove_port_vlan(2, 30) is True
    assert len(session.posts) == posts
    assert await driver.set_port_pvid(2, 1) is True
    assert session.posts[-1][1] == {"pbm": "2", "pvid": "1"}


@pytest.mark.parametrize(
    ("flat", "vlan_id", "refusal"),
    [(True, 30, "flat_mode"), (False, 40, "vlan_not_a_zone"), (False, 30, None)],
)
def test_access_vlan_must_be_served_by_the_router(
    monkeypatch, flat, vlan_id, refusal
) -> None:
    from api.network.zones.manager import zone_manager

    monkeypatch.setattr(zone_manager, "_is_flat_mode", lambda: flat)
    monkeypatch.setattr(
        orchestrator, "zone_vlan_map", lambda: {"iot": {"vlan_id": 30, "name": "IoT"}}
    )
    assert orchestrator.access_vlan_refusal(vlan_id) == refusal


async def test_orchestrator_uses_access_port_and_skips_unserved_vlans(
    monkeypatch,
) -> None:
    from api.network.switch.models import SwitchVlan, VlanAssignment

    mac = "AA:BB:CC:DD:EE:FF"
    orch = orchestrator.SwitchOrchestrator()
    driver = AsyncMock()
    driver.set_access_port.return_value = True
    driver.find_port_for_macs.return_value = 2
    driver.get_vlans.return_value = [
        SwitchVlan(vlan_id=30, ports=[VlanAssignment(port=2, tagged=True)])
    ]
    orch._drivers = {mac: driver}
    orch._switches = {mac: MagicMock(ports=8, model="GS108", ip=None)}
    recorded: list = []

    async def record(*args):
        recorded.append(args)

    async def macs():
        return {"02:00:00:00:00:01"}

    monkeypatch.setattr(orchestrator, "router_macs", macs)
    monkeypatch.setattr(orchestrator.assignments, "record", record)
    monkeypatch.setattr(orchestrator, "db", AsyncMock(get=AsyncMock(return_value={})))
    monkeypatch.setattr(
        orchestrator,
        "zone_vlan_map",
        lambda *_a: {"iot": {"vlan_id": 30, "name": "IoT"}},
    )
    monkeypatch.setattr(orchestrator, "access_vlan_refusal", lambda _v, _m=None: None)
    assert await orch.set_device_port_vlan(mac, 3, 30) is True
    driver.set_access_port.assert_awaited_once_with(3, 30)
    driver.set_port_vlan.assert_not_called()
    assert recorded == [(mac, 3, 30, "iot", "GS108")]

    with pytest.raises(orchestrator.SwitchWriteRefused) as err:
        await orch.set_device_port_vlan(mac, 2, 30)
    assert err.value.code == "uplink_port"

    driver.reset_mock()
    driver.find_port_for_macs.return_value = None
    with pytest.raises(orchestrator.SwitchWriteRefused) as err:
        await orch.set_device_port_vlan(mac, 3, 30)
    assert err.value.code == "uplink_unknown"
    driver.set_access_port.assert_not_called()

    driver.reset_mock()
    monkeypatch.setattr(
        orchestrator, "access_vlan_refusal", lambda _v, _m=None: "flat_mode"
    )
    assert await orch.set_device_port_vlan(mac, 3, 30) is False
    driver.set_access_port.assert_not_called()


@pytest.mark.parametrize("refusal", ["flat_mode", "vlan_not_a_zone"])
async def test_route_refuses_before_touching_the_switch(monkeypatch, refusal) -> None:
    switch = SimpleNamespace(mac="AA:BB:CC:DD:EE:FF", ip=None, ports=8)
    orch = SimpleNamespace(
        set_device_port_vlan=AsyncMock(return_value=True),
        get_all_switches=AsyncMock(return_value=[switch]),
    )
    monkeypatch.setattr(sw, "switch_orchestrator", orch)
    monkeypatch.setattr(sw, "switch_vlan_map", AsyncMock(return_value={}))
    monkeypatch.setattr(sw, "access_vlan_refusal", lambda _v, _m=None: refusal)

    with pytest.raises(HTTPException) as exc:
        await sw.set_port_vlan.__wrapped__(  # type: ignore[attr-defined]
            mac="AA:BB:CC:DD:EE:FF",
            port=3,
            request=sw.PortVlanRequest(vlan_id=30),
            http_request=None,
            current_user=SimpleNamespace(username="admin"),
        )
    assert exc.value.status_code == 409
    assert exc.value.detail["code"] == f"switch.error.{refusal}"
    orch.set_device_port_vlan.assert_not_called()
