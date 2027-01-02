#!/usr/bin/env python3

import asyncio
import re
from ast import literal_eval
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from urllib.parse import urlencode

import aiohttp

from ....infrastructure.logging.logger_factory import get_module_logger
from ..base_driver import SwitchDriver, SwitchReadError
from ..models import (
    PortPacketCounters,
    PortSpeed,
    PortState,
    PortStatus,
    SwitchCapability,
    SwitchInfo,
    SwitchVlan,
    VlanAssignment,
)

_audit_silent_logger = get_module_logger(__name__)
_logger = get_module_logger(__name__)

TPLINK_PORT_NOT_MEMBER = 0
TPLINK_PORT_UNTAGGED = 1
TPLINK_PORT_TAGGED = 2

LOGIN_TIMEOUT = 10
REQUEST_TIMEOUT = 15
STATISTICS_TIMEOUT = 4
RESTART_PROBE_TIMEOUT = 2
RESTART_PROBES = 8

_READ_PORT_LIMIT = 64

_MODEL_PORTS = {105: 5, 108: 8, 116: 16, 1016: 16, 1024: 24}
_NEGOTIATED_SPEEDS = {
    2: (PortSpeed.SPEED_10M, "half"),
    3: (PortSpeed.SPEED_10M, "full"),
    4: (PortSpeed.SPEED_100M, "half"),
    5: (PortSpeed.SPEED_100M, "full"),
    6: (PortSpeed.SPEED_1G, "full"),
}


_LOGIN_PAGE = re.compile(r"logon\.cgi|type\s*=\s*[\"']?password", re.IGNORECASE)


def _is_login_page(body: str, url: str = "") -> bool:
    return "logon" in url.lower() or bool(_LOGIN_PAGE.search(body))


class TPLinkEasySmartDriver(SwitchDriver):

    DRIVER_ID = "tplink_easy_smart"

    def __init__(self) -> None:
        self._ip: str = ""
        self._session: aiohttp.ClientSession | None = None
        self._model: str = ""
        self._ports: int | None = None
        self._firmware: str | None = None
        self._hardware_version: str | None = None
        self._bitmap_vlan = False
        self._lag_ports: set[int] = set()
        self._connected: bool = False
        self._username: str = ""
        self._password: str = ""

    @property
    def connected(self) -> bool:
        return self._session is not None

    def _write_ports(self, action: str) -> int | None:
        if self._ports is None:
            _logger.warning(
                f"TP-Link at {self._ip}: model {self._model or 'unknown'} has an "
                f"unknown port count - {action} refused"
            )
        return self._ports

    async def connect(self, ip: str, username: str, password: str) -> bool:
        self._ip = ip
        self._username = username
        self._password = password
        if not await self._login():
            return False
        await self._detect_model_info()
        self._connected = True
        _logger.info(
            f"Connected to TP-Link {self._model} at {ip} "
            f"({self._ports or 'unknown'} ports, firmware: {self._firmware})"
        )
        return True

    async def _login(self) -> bool:
        ip = self._ip
        username, password = self._username, self._password
        if self._session:
            await self._session.close()
            self._session = None

        try:
            timeout = aiohttp.ClientTimeout(total=LOGIN_TIMEOUT)
            self._session = aiohttp.ClientSession(
                timeout=timeout,
                cookie_jar=aiohttp.CookieJar(unsafe=True),
            )

            login_data = {
                "username": username,
                "password": password,
                "cpassword": "",
                "logon": "Login",
            }

            async with self._session.post(
                f"http://{ip}/logon.cgi", data=login_data, allow_redirects=False
            ) as resp:
                if resp.status not in (200, 301, 302, 303):
                    _logger.warning(f"TP-Link login failed at {ip}: HTTP {resp.status}")
                    await self.disconnect()
                    return False

            async with self._session.get(
                f"http://{ip}/PortSettingRpm.htm", allow_redirects=False
            ) as resp:
                if resp.status != 200 or _is_login_page(
                    await resp.text(), str(resp.url)
                ):
                    _logger.warning(
                        f"TP-Link login at {ip}: protected page inaccessible"
                    )
                    await self.disconnect()
                    return False
            return True

        except (aiohttp.ClientError, TimeoutError, OSError) as e:
            _logger.warning(f"TP-Link connection failed at {ip}: {e}")
            await self.disconnect()
            return False

    async def disconnect(self) -> None:
        self._connected = False
        if self._session:
            await self._session.close()
            self._session = None

    async def get_info(self) -> SwitchInfo:
        return SwitchInfo(
            ip=self._ip,
            mac="",
            manufacturer="TP-Link",
            model=self._model,
            firmware=self._firmware,
            hardware_version=self._hardware_version,
            ports=self._ports or 0,
            capabilities=[
                SwitchCapability.VLAN_802_1Q,
                SwitchCapability.QOS,
                SwitchCapability.IGMP_SNOOPING,
                SwitchCapability.LOOP_PREVENTION,
                SwitchCapability.PORT_MIRROR,
            ],
            driver_id=self.DRIVER_ID,
            managed=True,
            discovered_at=datetime.now(UTC).isoformat(),
            last_seen=datetime.now(UTC).isoformat(),
        )

    async def get_vlans(self) -> list[SwitchVlan]:
        html = await self._fetch("Vlan8021QRpm.htm")
        vlans = self._parse_vlan_config(html)
        if not vlans:
            raise SwitchReadError(
                f"no 802.1Q VLAN table on {self._ip} (is 802.1Q VLAN enabled?)"
            )
        return vlans

    async def create_vlan(
        self, vlan_id: int, name: str, tagged_ports: Sequence[int] = ()
    ) -> bool:
        if not self._session:
            return False
        count = self._write_ports(f"creating VLAN {vlan_id}")
        if count is None:
            return False

        tagged = set(tagged_ports)
        if self._bitmap_vlan:
            if tagged & self._lag_ports:
                return False
            return await self._write_bitmap_vlan(
                vlan_id, name, dict.fromkeys(tagged, True)
            )
        form_data = {
            "vlanId": str(vlan_id),
            "vlanName": name[:15],
        }
        for port in range(1, count + 1):
            form_data[f"port{port}"] = str(
                TPLINK_PORT_TAGGED if port in tagged else TPLINK_PORT_NOT_MEMBER
            )
        form_data["addVlan"] = "Add"

        try:
            html = await self._fetch("Vlan8021QRpm.htm", form_data)
            if _refused(html):
                _logger.warning(f"TP-Link returned error creating VLAN {vlan_id}")
                return False
            created = any(v.vlan_id == vlan_id for v in await self.get_vlans())
        except SwitchReadError as e:
            _logger.warning(f"Failed to create VLAN {vlan_id} on {self._ip}: {e}")
            return False
        if not created:
            _logger.warning(f"VLAN {vlan_id} is not on {self._ip} after creating it")
            return False
        _logger.info(f"Created VLAN {vlan_id} ({name}) on {self._model} at {self._ip}")
        return True

    async def delete_vlan(self, vlan_id: int) -> bool:
        if not self._session or vlan_id == 1:
            return False

        form_data = {
            "vlanId": str(vlan_id),
            "delVlan": "Delete",
        }

        try:
            if self._bitmap_vlan:
                await self._fetch(
                    _query("qvlanSet.cgi", {"selVlans": vlan_id, "qvlan_del": "Delete"})
                )
                return all(v.vlan_id != vlan_id for v in await self.get_vlans())
            html = await self._fetch("Vlan8021QRpm.htm", form_data)
            gone = not _refused(html) and all(
                v.vlan_id != vlan_id for v in await self.get_vlans()
            )
        except SwitchReadError as e:
            _logger.warning(f"Failed to delete VLAN {vlan_id} on {self._ip}: {e}")
            return False
        if gone:
            _logger.info(f"Deleted VLAN {vlan_id} from {self._model} at {self._ip}")
        return gone

    async def set_port_vlan(self, port: int, vlan_id: int, tagged: bool) -> bool:
        if not self._session:
            return False

        vlans = await self.get_vlans()
        target_vlan = next((v for v in vlans if v.vlan_id == vlan_id), None)

        if not target_vlan:
            _logger.warning(f"VLAN {vlan_id} not found on switch — create it first")
            return False

        state = TPLINK_PORT_TAGGED if tagged else TPLINK_PORT_UNTAGGED
        if not await self._write_membership(target_vlan, port, state):
            return False
        tag_str = "tagged" if tagged else "untagged"
        _logger.info(
            f"Set port {port} as {tag_str} on VLAN {vlan_id} "
            f"({self._model} at {self._ip})"
        )
        return True

    async def remove_port_vlan(self, port: int, vlan_id: int) -> bool:
        if not self._session:
            return False
        vlans = await self.get_vlans()
        target = next((v for v in vlans if v.vlan_id == vlan_id), None)
        if target is None or not any(a.port == port for a in target.ports):
            return True
        return await self._write_membership(target, port, TPLINK_PORT_NOT_MEMBER)

    async def set_port_pvid(self, port: int, vlan_id: int) -> bool:
        return await self._write_pvid(port, vlan_id)

    async def find_port_for_macs(self, macs: Iterable[str]) -> int | None:
        return None

    async def set_access_port(self, port: int, vlan_id: int) -> bool:
        if not self._session:
            return False

        vlans = await self.get_vlans()
        target_vlan = next((v for v in vlans if v.vlan_id == vlan_id), None)
        if not target_vlan:
            _logger.warning(f"VLAN {vlan_id} not found on switch — create it first")
            return False

        before = next((a for a in target_vlan.ports if a.port == port), None)
        if not await self._write_membership(target_vlan, port, TPLINK_PORT_UNTAGGED):
            return False

        if not await self._write_pvid(port, vlan_id):
            previous = (
                TPLINK_PORT_NOT_MEMBER
                if before is None
                else TPLINK_PORT_TAGGED if before.tagged else TPLINK_PORT_UNTAGGED
            )
            await self._write_membership(target_vlan, port, previous)
            return False

        removed_all = True
        for vlan in vlans:
            if vlan.vlan_id == vlan_id or not any(a.port == port for a in vlan.ports):
                continue
            if not await self._write_membership(vlan, port, TPLINK_PORT_NOT_MEMBER):
                _logger.warning(
                    f"Port {port} is still a member of VLAN {vlan.vlan_id} "
                    f"on {self._model} at {self._ip}"
                )
                removed_all = False

        if removed_all:
            _logger.info(
                f"Port {port} is an access port of VLAN {vlan_id} "
                f"({self._model} at {self._ip})"
            )
        return removed_all

    async def set_uplink_trunk(self, port: int, vlan_ids: list[int]) -> bool:
        success = True
        for vlan_id in vlan_ids:
            if not await self.set_port_vlan(port, vlan_id, tagged=True):
                _logger.warning(
                    f"Failed to set trunk for VLAN {vlan_id} on port {port}"
                )
                success = False

        if success:
            _logger.info(
                f"Uplink port {port} configured as trunk for VLANs "
                f"{vlan_ids} on {self._model}"
            )

        return success

    async def get_port_status(self) -> list[PortStatus]:
        if not self._session:
            return []
        try:
            html = await self._fetch("PortSettingRpm.htm")
        except SwitchReadError as e:
            _logger.warning(f"Failed to read port status from {self._ip}: {e}")
            return []
        ports = self._parse_port_status(html)
        if self._bitmap_vlan and ports:
            try:
                pvids = await self._read_bitmap_pvids()
            except SwitchReadError as exc:
                _logger.debug("TP-Link PVIDs unavailable: %s", exc)
            else:
                for port in ports:
                    port.vlan_id = pvids.get(port.port)
        return ports

    async def get_port_details(self) -> list[PortStatus]:
        settings = await self.get_port_status()
        if not self._session:
            return settings
        try:
            page = await self._fetch(
                "PortStatisticsRpm.htm", request_timeout=STATISTICS_TIMEOUT
            )
        except SwitchReadError as exc:
            _logger.debug("TP-Link port statistics unavailable: %s", exc)
            return settings

        statistics = {
            port.port: port for port in self._parse_port_arrays(page, statistics=True)
        }
        for port in settings:
            observed = statistics.pop(port.port, None)
            if observed is not None:
                if port.enabled is None:
                    port.enabled = observed.enabled
                if port.state == PortState.UNKNOWN:
                    port.state = observed.state
                    port.speed = observed.speed
                    port.duplex = observed.duplex
                port.packets = observed.packets
        return sorted([*settings, *statistics.values()], key=lambda port: port.port)

    async def apply_config(self) -> bool:
        if not self._session:
            return False
        try:
            if self._bitmap_vlan:
                return bool(await self.get_vlans())
            html = await self._fetch("SystemSaveRpm.htm", {"save": "Save"})
        except SwitchReadError as e:
            _logger.warning(f"Failed to save config on {self._ip}: {e}")
            return False
        if _refused(html):
            _logger.warning(f"TP-Link refused to save its config at {self._ip}")
            return False
        _logger.info(f"Config saved to flash on {self._model} at {self._ip}")
        return True

    async def restart(self) -> bool:
        if not self._session or not await self.apply_config():
            return False
        modern = ("GET", {"reboot_op": "1"})
        legacy = ("POST", {"reboot_op": "reboot"})
        for method, fields in (
            (modern, legacy) if self._bitmap_vlan else (legacy, modern)
        ):
            await self._send_restart(method, fields)
            if await self._stopped_answering():
                _logger.info(f"TP-Link {self._model} at {self._ip} is restarting")
                await self.disconnect()
                return True
        _logger.warning(f"TP-Link at {self._ip} did not restart")
        return False

    async def _send_restart(self, method: str, fields: dict[str, str]) -> None:
        if not self._session:
            return
        sent = {"params": fields} if method == "GET" else {"data": fields}
        try:
            async with self._session.request(
                method,
                f"http://{self._ip}/reboot.cgi",
                timeout=aiohttp.ClientTimeout(total=LOGIN_TIMEOUT),
                allow_redirects=False,
                **sent,
            ) as resp:
                await resp.read()
        except (aiohttp.ClientError, TimeoutError, OSError) as e:
            _logger.debug(f"Restart request to {self._ip} not answered: {e}")

    async def _stopped_answering(self) -> bool:
        for _ in range(RESTART_PROBES):
            await asyncio.sleep(1)
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(self._ip, 80), RESTART_PROBE_TIMEOUT
                )
            except (TimeoutError, OSError):
                return True
            writer.close()
        return False

    @staticmethod
    async def fingerprint(ip: str) -> str | None:
        try:
            timeout = aiohttp.ClientTimeout(total=5)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(f"http://{ip}/", ssl=False) as resp:
                    if resp.status != 200:
                        return None

                    html = await resp.text()
                    pattern = r"TP-LINK.*(Easy Smart|Gigabit.*Switch)"
                    if not re.search(pattern, html, re.IGNORECASE):
                        return None

                    known_models = [
                        "TL-SG105E",
                        "TL-SG108E",
                        "TL-SG116E",
                        "TL-SG1016DE",
                        "TL-SG1024DE",
                        "TL-SG105PE",
                        "TL-SG108PE",
                        "TL-SG1016PE",
                    ]
                    for model in known_models:
                        if model in html:
                            return model

                    return "TL-SG-unknown"

        except (aiohttp.ClientError, TimeoutError, OSError):
            return None

    async def _fetch(
        self,
        page: str,
        data: dict[str, str] | None = None,
        *,
        request_timeout: int = REQUEST_TIMEOUT,
    ) -> str:
        url = f"http://{self._ip}/{page}"
        timeout = aiohttp.ClientTimeout(total=request_timeout)
        for attempt in (1, 2):
            if not self._session:
                raise SwitchReadError(f"no session with {self._ip}")
            try:
                call = (
                    self._session.get(url, timeout=timeout)
                    if data is None
                    else self._session.post(url, data=data, timeout=timeout)
                )
                async with call as resp:
                    status = resp.status
                    body = await resp.text() if status == 200 else ""
                    final_url = str(getattr(resp, "url", "") or "")
            except (aiohttp.ClientError, TimeoutError, OSError) as e:
                raise SwitchReadError(f"{page} on {self._ip}: {e}") from e
            expired = status in (401, 403) or (
                status == 200 and _is_login_page(body, final_url)
            )
            if status == 200 and not expired:
                return body
            if not expired:
                raise SwitchReadError(f"{page} on {self._ip}: HTTP {status}")
            if attempt == 1 and self._username:
                _logger.info(f"TP-Link session at {self._ip} expired - signing in")
                if await self._login():
                    continue
            break
        raise SwitchReadError(f"{page} on {self._ip}: not signed in")

    async def _write_bitmap_vlan(
        self, vlan_id: int, name: str, members: dict[int, bool]
    ) -> bool:
        count = self._write_ports(f"writing VLAN {vlan_id}")
        if not count or not 1 <= vlan_id <= 4094 or not members:
            return False
        if any(not 1 <= port <= count for port in members):
            return False

        short_name = re.sub(r"[^A-Za-z0-9_-]", "_", name)[:10] or f"VLAN{vlan_id}"
        params: dict[str, str | int] = {
            "vid": vlan_id,
            "vname": short_name,
            "qvlan_add": "Add/Modify",
        }
        for port in range(1, count + 1):
            params[f"selType_{port}"] = 2 if port not in members else int(members[port])
        try:
            await self._fetch(_query("qvlanSet.cgi", params))
            actual = next(
                (vlan for vlan in await self.get_vlans() if vlan.vlan_id == vlan_id),
                None,
            )
        except SwitchReadError as exc:
            _logger.warning("Failed to write VLAN %s on %s: %s", vlan_id, self._ip, exc)
            return False
        return (
            actual is not None
            and {port.port: port.tagged for port in actual.ports} == members
        )

    async def _read_bitmap_pvids(self) -> dict[int, int]:
        page = await self._fetch(
            "Vlan8021QPvidRpm.htm", request_timeout=STATISTICS_TIMEOUT
        )
        block = _js_block(page, "pvid_ds")
        if block is None or _js_number(block, "state") != 1:
            return {}
        count = _js_number(block, "portNum")
        values = _js_list(block, "pvids")
        if (
            count is None
            or count != self._ports
            or values is None
            or len(values) != count
            or any(type(vid) is not int or not 1 <= vid <= 4094 for vid in values)
        ):
            return {}
        return dict(enumerate(values, start=1))

    async def _write_membership(self, vlan: SwitchVlan, port: int, state: int) -> bool:
        if not self._session:
            return False
        count = self._write_ports(f"changing VLAN {vlan.vlan_id}")
        if count is None:
            return False

        if not 1 <= port <= count:
            return False
        if self._bitmap_vlan:
            if port in self._lag_ports:
                return False
            members = {entry.port: entry.tagged for entry in vlan.ports}
            if state == TPLINK_PORT_NOT_MEMBER:
                members.pop(port, None)
            else:
                members[port] = state == TPLINK_PORT_TAGGED
            return await self._write_bitmap_vlan(vlan.vlan_id, vlan.name, members)

        form_data = {
            "vlanId": str(vlan.vlan_id),
            "vlanName": vlan.name[:15],
        }
        port_map = {a.port: a.tagged for a in vlan.ports}
        for p in range(1, count + 1):
            if p == port:
                form_data[f"port{p}"] = str(state)
            elif p in port_map:
                form_data[f"port{p}"] = str(
                    TPLINK_PORT_TAGGED if port_map[p] else TPLINK_PORT_UNTAGGED
                )
            else:
                form_data[f"port{p}"] = str(TPLINK_PORT_NOT_MEMBER)
        form_data["modVlan"] = "Modify"

        try:
            await self._fetch("Vlan8021QRpm.htm", form_data)
            after = next(
                (v for v in await self.get_vlans() if v.vlan_id == vlan.vlan_id), None
            )
        except SwitchReadError as e:
            _logger.warning(
                f"Failed to set port {port} VLAN {vlan.vlan_id} on {self._ip}: {e}"
            )
            return False
        member = (
            next((a for a in after.ports if a.port == port), None) if after else None
        )
        if state == TPLINK_PORT_NOT_MEMBER:
            done = member is None
        else:
            done = member is not None and member.tagged == (state == TPLINK_PORT_TAGGED)
        if not done:
            _logger.warning(
                f"TP-Link at {self._ip} did not take port {port} on VLAN "
                f"{vlan.vlan_id}"
            )
        return done

    async def _write_pvid(self, port: int, vlan_id: int) -> bool:
        if not self._session:
            return False
        count = self._write_ports(f"PVID of port {port}")
        if count is None or not 1 <= port <= count:
            return False

        try:
            if self._bitmap_vlan:
                if port in self._lag_ports or not 1 <= vlan_id <= 4094:
                    return False
                await self._fetch(
                    _query("vlanPvidSet.cgi", {"pbm": 1 << (port - 1), "pvid": vlan_id})
                )
                return (await self._read_bitmap_pvids()).get(port) == vlan_id
            html = await self._fetch(
                "QVlanPvidRpm.htm",
                {"pbm": str(1 << (port - 1)), "pvid": str(vlan_id)},
            )
        except SwitchReadError as e:
            _logger.warning(f"Failed to set PVID {vlan_id} on port {port}: {e}")
            return False
        if _refused(html):
            _logger.warning(
                f"TP-Link refused PVID {vlan_id} on port {port} at {self._ip}"
            )
            return False
        return True

    async def _detect_model_info(self) -> None:
        if not self._session:
            return

        try:
            async with self._session.get(
                f"http://{self._ip}/SystemInfoRpm.htm",
                timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT),
            ) as resp:
                if resp.status != 200:
                    return

                html = await resp.text()

                model_match = re.search(r"(TL-SG\d+\w*E?)", html, re.IGNORECASE)
                if model_match:
                    self._model = model_match.group(1).upper()

                port_match = re.search(r"SG(\d+)", self._model)
                if port_match:
                    self._ports = _MODEL_PORTS.get(int(port_match.group(1)))
                if self._ports is None:
                    _logger.warning(
                        f"TP-Link at {self._ip}: port count of model "
                        f"{self._model or 'unknown'} unknown - read-only"
                    )

                firmware = _system_info_value(html, "firmwareStr")
                legacy = re.search(
                    r"Firmware\s*Version[:\s]*([^\s<]+)", html, re.IGNORECASE
                )
                self._firmware = firmware or (legacy[1] if legacy else None)
                self._hardware_version = _system_info_value(html, "hardwareStr")

        except (aiohttp.ClientError, TimeoutError, OSError) as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

    def _parse_bitmap_vlan_config(self, block: str) -> list[SwitchVlan]:
        count = _js_number(block, "portNum")
        rows = _js_number(block, "count")
        if (
            _js_number(block, "state") != 1
            or count is None
            or not 1 <= count <= _READ_PORT_LIMIT
            or (self._ports is not None and self._ports != count)
            or not rows
        ):
            return []

        vids = _js_list(block, "vids")
        names = _js_list(block, "names")
        tagged = _js_list(block, "tagMbrs")
        untagged = _js_list(block, "untagMbrs")
        if vids is None or names is None or tagged is None or untagged is None:
            return []
        if any(len(items) != rows for items in (vids, names, tagged, untagged)):
            return []
        if any(type(vid) is not int or not 1 <= vid <= 4094 for vid in vids):
            return []
        if len(set(vids)) != rows or 1 not in vids:
            return []

        vlans = []
        for vid, name, tags, untags in zip(vids, names, tagged, untagged, strict=True):
            if (
                not isinstance(name, str)
                or any(
                    type(mask) is not int or mask < 0 or mask >= 1 << count
                    for mask in (tags, untags)
                )
                or tags & untags
            ):
                return []
            ports = [
                VlanAssignment(port=index + 1, tagged=bool(tags & (1 << index)))
                for index in range(count)
                if (tags | untags) & (1 << index)
            ]
            vlans.append(SwitchVlan(vlan_id=vid, name=name, ports=ports))
        lag_ids = _js_list(block, "lagIds") or []
        self._lag_ports = {
            port
            for port, lag in enumerate(lag_ids, start=1)
            if type(lag) is int and lag > 0
        }
        self._ports = count
        return vlans

    def _parse_vlan_config(self, html: str) -> list[SwitchVlan]:
        block = _js_block(html, "qvlan_ds")
        if block is not None:
            self._bitmap_vlan = True
            return self._parse_bitmap_vlan_config(block)
        if self._bitmap_vlan:
            return []

        vlans: list[SwitchVlan] = []

        js_match = re.search(
            r"vlan(?:Data|List)\s*=\s*\[\s*\[[^\[\]]*\]"
            r"(?:[\s,]*\[[^\[\]]*\])*[\s,]*\]",
            html,
            re.IGNORECASE | re.DOTALL,
        )
        if js_match:
            return self._parse_js_vlan_data(js_match.group(0))

        row_pattern = re.compile(
            r"<tr[^>]*>\s*<td[^>]*>(\d+)</td>\s*<td[^>]*>([^<]*)</td>"
            r"((?:\s*<td[^>]*>[^<]*</td>)+)",
            re.IGNORECASE | re.DOTALL,
        )

        for match in row_pattern.finditer(html):
            vlan_id = int(match.group(1))
            name = match.group(2).strip()
            port_cells = match.group(3)

            ports: list[VlanAssignment] = []
            port_values = re.findall(r"<td[^>]*>([^<]*)</td>", port_cells)

            for i, val in enumerate(port_values):
                port_num = i + 1
                if port_num > (self._ports or _READ_PORT_LIMIT):
                    break

                val = val.strip().lower()
                if val in ("tagged", "2", "t"):
                    ports.append(VlanAssignment(port=port_num, tagged=True))
                elif val in ("untagged", "1", "u"):
                    ports.append(VlanAssignment(port=port_num, tagged=False))

            if ports:
                vlans.append(SwitchVlan(vlan_id=vlan_id, name=name, ports=ports))

        return vlans

    def _parse_js_vlan_data(self, js_text: str) -> list[SwitchVlan]:
        vlans: list[SwitchVlan] = []

        vlan_pattern = re.compile(r'\[(\d+)\s*,\s*"([^"]*)"' r"((?:\s*,\s*\d)+)\s*\]")

        for match in vlan_pattern.finditer(js_text):
            vlan_id = int(match.group(1))
            name = match.group(2)
            port_values_str = match.group(3)

            port_values = [
                int(v.strip()) for v in port_values_str.split(",") if v.strip()
            ]

            ports: list[VlanAssignment] = []
            for i, val in enumerate(port_values):
                port_num = i + 1
                if port_num > (self._ports or _READ_PORT_LIMIT):
                    break

                if val == TPLINK_PORT_TAGGED:
                    ports.append(VlanAssignment(port=port_num, tagged=True))
                elif val == TPLINK_PORT_UNTAGGED:
                    ports.append(VlanAssignment(port=port_num, tagged=False))

            vlans.append(SwitchVlan(vlan_id=vlan_id, name=name, ports=ports))

        return vlans

    def _parse_port_arrays(
        self, html: str, *, statistics: bool = False
    ) -> list[PortStatus]:
        page = re.search(r"\ball_info\s*=\s*\{([^{}]{1,8192})\}", html)
        maximum = re.search(r"\bmax_port_num\s*=\s*(\d{1,2})\s*;", html)
        count = self._ports or (int(maximum[1]) if maximum else 0)
        if page is None or not 0 < count <= _READ_PORT_LIMIT:
            return []
        arrays = {
            name: [value.strip() for value in values.split(",")]
            for name, values in re.findall(r"\b(\w+)\s*:\s*\[([\d,\s-]+)\]", page[1])
        }
        speed_key = "link_status" if statistics else "spd_act"
        if speed_key not in arrays:
            return []

        def number(name: str, index: int) -> int | None:
            values = arrays.get(name, [])
            if index >= len(values):
                return None
            raw = values[index]
            return (
                int(raw)
                if len(raw) <= 20 and raw.isascii() and raw.isdecimal()
                else None
            )

        def flag(name: str, index: int) -> bool | None:
            value = number(name, index)
            return bool(value) if value in (0, 1) else None

        result = []
        for index in range(min(count, len(arrays[speed_key]))):
            code = number(speed_key, index)
            speed, duplex = _NEGOTIATED_SPEEDS.get(
                code if code is not None else -1, (PortSpeed.UNKNOWN, "unknown")
            )
            state = PortState.UNKNOWN
            if speed != PortSpeed.UNKNOWN:
                state = PortState.UP
            elif code == 0:
                state = PortState.DOWN

            configured = number("spd_cfg", index)
            configured_speed, configured_duplex = _NEGOTIATED_SPEEDS.get(
                configured if configured is not None else -1, (None, None)
            )
            counters = (
                _packet_counters(arrays.get("pkts", []), index) if statistics else None
            )
            result.append(
                PortStatus(
                    port=index + 1,
                    state=state,
                    speed=speed,
                    duplex=duplex,
                    enabled=flag("state", index),
                    autonegotiation=(
                        True
                        if configured == 1
                        else (False if configured_speed is not None else None)
                    ),
                    configured_speed=configured_speed,
                    configured_duplex=configured_duplex,
                    flow_control_configured=flag("fc_cfg", index),
                    flow_control_active=flag("fc_act", index),
                    lag_group=number("trunk_info", index),
                    packets=counters,
                )
            )
        return result

    def _parse_port_status(self, html: str) -> list[PortStatus]:
        ports = self._parse_port_arrays(html)
        if ports:
            return ports

        js_match = re.search(
            r"port(?:Data|List)\s*=\s*(\[.+?\]);",
            html,
            re.IGNORECASE | re.DOTALL,
        )
        if js_match:
            port_pattern = re.compile(
                r"\[(\d+)\s*,"
                r'\s*"([^"]*)"'
                r'\s*,\s*"([^"]*)"'
                r'\s*,\s*"([^"]*)"'
                r'\s*,\s*"([^"]*)"'
                r"\s*\]"
            )
            for m in port_pattern.finditer(js_match.group(1)):
                port_num = int(m.group(1))
                negotiated = m.group(4)
                link_state = m.group(5).lower()

                state = PortState.UP if "up" in link_state else PortState.DOWN

                speed = PortSpeed.UNKNOWN
                if "1000" in negotiated:
                    speed = PortSpeed.SPEED_1G
                elif "100" in negotiated:
                    speed = PortSpeed.SPEED_100M
                elif "10" in negotiated:
                    speed = PortSpeed.SPEED_10M

                negotiated_lower = negotiated.lower()
                duplex = next(
                    (mode for mode in ("full", "half") if mode in negotiated_lower),
                    "unknown",
                )
                enabled = {
                    "enable": True,
                    "enabled": True,
                    "disable": False,
                    "disabled": False,
                }
                setting = m.group(3).strip().lower()

                ports.append(
                    PortStatus(
                        port=port_num,
                        state=state,
                        speed=speed,
                        duplex=duplex,
                        enabled=enabled.get(m.group(2).strip().lower()),
                        autonegotiation=True if setting == "auto" else None,
                    )
                )

        if not ports:
            for p in range(1, (self._ports or 0) + 1):
                ports.append(PortStatus(port=p))

        return ports


def _packet_counters(values: list[str], port_index: int) -> PortPacketCounters | None:
    start = 4 * port_index
    fields = values[start : start + 4]
    if len(fields) != 4 or not all(
        len(value) <= 20 and value.isascii() and value.isdecimal() for value in fields
    ):
        return None
    tx_good, tx_bad, rx_good, rx_bad = map(int, fields)
    return PortPacketCounters(
        tx_good=tx_good, tx_bad=tx_bad, rx_good=rx_good, rx_bad=rx_bad
    )


def _system_info_value(html: str, field: str) -> str | None:
    match = re.search(rf"""\b{field}\s*:\s*\[\s*["']([^"'<>{{}}]{{1,120}})["']""", html)
    return (match[1].strip() or None) if match else None


def _query(page: str, params: dict[str, str | int]) -> str:
    return f"{page}?{urlencode(params)}"


def _js_block(page: str, name: str) -> str | None:
    match = re.search(rf"\b{name}\s*=\s*\{{([^{{}}]{{1,8192}})\}}", page)
    return match[1] if match else None


def _js_number(block: str, name: str) -> int | None:
    match = re.search(rf"\b{name}\s*:\s*(\d{{1,4}})\s*(?:,|$)", block)
    return int(match[1]) if match else None


def _js_list(block: str, name: str) -> list | None:
    match = re.search(rf"\b{name}\s*:\s*(\[[^\[\]]{{0,8192}}\])", block)
    if not match:
        return None
    try:
        result = literal_eval(match[1])
    except (ValueError, SyntaxError):
        return None
    return result if isinstance(result, list) else None


def _refused(html: str) -> bool:
    return "error" in html.lower()


__all__ = ["TPLinkEasySmartDriver"]
