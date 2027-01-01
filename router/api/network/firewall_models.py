#!/usr/bin/env python3

import re
from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel

VALID_INTERFACE_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,15}$")
VALID_PROTOCOL_PATTERN = re.compile(r"^(tcp|udp|icmp|esp|ah)$")
VALID_PORT_PATTERN = re.compile(r"^([0-9]{1,5}|[0-9]{1,5}:[0-9]{1,5})$")
VALID_IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)
VALID_CIDR_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)/(?:[0-9]|[1-2][0-9]|3[0-2])$"
)

_DANGEROUS_RULE_CHARS = frozenset(
    {"|", ";", "&", "$", "`", "(", ")", "{", "}", "<", ">"}
)


class FirewallAction(str, Enum):
    ACCEPT = "ACCEPT"
    DROP = "DROP"
    REJECT = "REJECT"
    LOG = "LOG"


class FirewallChain(str, Enum):
    INPUT = "INPUT"
    OUTPUT = "OUTPUT"
    FORWARD = "FORWARD"


NETMAP_BROWSER_MARK = "0x40000000"


class FirewallRule(BaseModel):

    rule_id: str
    chain: FirewallChain
    action: FirewallAction
    source_ip: str | None = None
    dest_ip: str | None = None
    source_mac: str | None = None
    protocol: str | None = None
    source_port: str | None = None
    dest_port: str | None = None
    interface_in: str | None = None
    interface_out: str | None = None
    comment: str | None = None
    priority: int = 1000
    temporary: bool = False
    expires_at: datetime | None = None
    created_at: datetime
    created_by: str
    family: Literal["ipv4", "ipv6"] | None = None
    browser_exception: Literal["original", "reply"] | None = None


class ZoneConfig(BaseModel):

    zone_name: str
    interface: str
    subnet: str
    vlan_id: int | None = None
    allowed_protocols: list[str] = ["tcp", "udp"]
    default_action: FirewallAction = FirewallAction.DROP
    inter_zone_access: dict[str, bool] = {}
    internet_access: bool = True
    ipv6_enabled: bool = True
    flat_mode_ip_start: str | None = None
    flat_mode_ip_end: str | None = None
