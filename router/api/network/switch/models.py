#!/usr/bin/env python3

from enum import Enum

from pydantic import BaseModel, Field


class SwitchCapability(str, Enum):

    VLAN_802_1Q = "vlan_802_1q"
    PORT_MIRROR = "port_mirror"
    QOS = "qos"
    IGMP_SNOOPING = "igmp_snooping"
    LOOP_PREVENTION = "loop_prevention"


class PortState(str, Enum):

    UP = "up"
    DOWN = "down"
    UNKNOWN = "unknown"


class PortSpeed(str, Enum):

    SPEED_10M = "10M"
    SPEED_100M = "100M"
    SPEED_1G = "1G"
    SPEED_2_5G = "2.5G"
    UNKNOWN = "unknown"


class SwitchInfo(BaseModel):

    ip: str
    mac: str
    manufacturer: str = ""
    model: str = ""
    firmware: str | None = None
    hardware_version: str | None = None
    ports: int = 5
    uplink_port: int | None = None
    capabilities: list[SwitchCapability] = Field(default_factory=list)
    driver_id: str = ""
    managed: bool = False
    discovered_at: str = ""
    last_seen: str = ""


class NetworkSwitch(BaseModel):

    mac: str
    name: str
    ip: str | None = None
    router_port: str | None = None
    ports: int | None = None
    connected: bool = False
    vlan_capable: bool | None = None


class PortPacketCounters(BaseModel):

    tx_good: int
    tx_bad: int
    rx_good: int
    rx_bad: int


class PortInterfaceCounters(BaseModel):

    rx_octets: str | None = None
    tx_octets: str | None = None
    rx_errors: int | None = None
    tx_errors: int | None = None
    rx_discards: int | None = None
    tx_discards: int | None = None


class PortStatus(BaseModel):

    port: int
    state: PortState = PortState.UNKNOWN
    speed: PortSpeed = PortSpeed.UNKNOWN
    speed_mbps: int | None = None
    interface_name: str | None = None
    duplex: str = "unknown"
    vlan_id: int | None = None
    tagged: bool = False
    enabled: bool | None = None
    autonegotiation: bool | None = None
    configured_speed: PortSpeed | None = None
    configured_duplex: str | None = None
    flow_control_configured: bool | None = None
    flow_control_active: bool | None = None
    lag_group: int | None = None
    packets: PortPacketCounters | None = None
    interface_counters: PortInterfaceCounters | None = None


class VlanAssignment(BaseModel):

    port: int
    tagged: bool = False


class SwitchVlan(BaseModel):

    vlan_id: int
    name: str = ""
    ports: list[VlanAssignment] = Field(default_factory=list)


class SwitchStatus(BaseModel):

    switch: SwitchInfo
    vlans: list[SwitchVlan] = Field(default_factory=list)
    port_status: list[PortStatus] = Field(default_factory=list)
    connected: bool = False
    last_sync: str | None = None
    error: str | None = None
    error_code: str | None = None
    vlan_error: str | None = None


class SwitchCredentials(BaseModel):

    ip: str
    username: str = "admin"
    password: str = "admin"
    snmp_auth_protocol: str | None = None
    snmp_auth_key: str | None = None
    snmp_priv_protocol: str | None = None
    snmp_priv_key: str | None = None


__all__ = [
    "PortInterfaceCounters",
    "PortPacketCounters",
    "PortSpeed",
    "PortState",
    "PortStatus",
    "SwitchCapability",
    "SwitchCredentials",
    "SwitchInfo",
    "SwitchStatus",
    "SwitchVlan",
    "VlanAssignment",
]
