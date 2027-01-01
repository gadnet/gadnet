#!/usr/bin/env python3

from abc import ABC, abstractmethod
from collections.abc import Iterable, Sequence

from .models import PortStatus, SwitchCredentials, SwitchInfo, SwitchVlan


class SwitchReadError(Exception):
    pass


class SwitchDriver(ABC):

    SAVES_CONFIG = True

    @property
    def connected(self) -> bool:
        return True

    @abstractmethod
    async def connect(self, ip: str, username: str, password: str) -> bool:
        pass

    async def connect_with(self, ip: str, credentials: SwitchCredentials) -> bool:
        return await self.connect(ip, credentials.username, credentials.password)

    @abstractmethod
    async def disconnect(self) -> None:
        pass

    @abstractmethod
    async def get_info(self) -> SwitchInfo:
        pass

    @abstractmethod
    async def get_vlans(self) -> list[SwitchVlan]:
        pass

    @abstractmethod
    async def create_vlan(
        self, vlan_id: int, name: str, tagged_ports: Sequence[int] = ()
    ) -> bool:
        pass

    @abstractmethod
    async def delete_vlan(self, vlan_id: int) -> bool:
        pass

    @abstractmethod
    async def set_port_vlan(self, port: int, vlan_id: int, tagged: bool) -> bool:
        pass

    async def remove_port_vlan(self, port: int, vlan_id: int) -> bool:
        return False

    async def set_port_pvid(self, port: int, vlan_id: int) -> bool:
        return False

    async def find_port_for_macs(self, macs: Iterable[str]) -> int | None:
        return None

    @abstractmethod
    async def set_access_port(self, port: int, vlan_id: int) -> bool:
        pass

    @abstractmethod
    async def set_uplink_trunk(self, port: int, vlan_ids: list[int]) -> bool:
        pass

    @abstractmethod
    async def get_port_status(self) -> list[PortStatus]:
        pass

    @abstractmethod
    async def apply_config(self) -> bool:
        pass

    @staticmethod
    @abstractmethod
    async def fingerprint(ip: str) -> str | None:
        pass


__all__ = ["SwitchDriver", "SwitchReadError"]
