#!/usr/bin/env python3

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any, Literal

from ..core.database import db
from ..core.exceptions import NetworkError, ValidationError
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_IFNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,15}$")
_REDIS_KEY = "routing:wan_sqm_config"
WAN_SQM_IFB = "ifb-wan"

DiffservMode = Literal["diffserv4", "diffserv3", "diffserv8", "besteffort", "voice"]
OverheadPreset = Literal[
    "none",
    "ethernet",
    "pppoe-ptm",
    "pppoe-llc",
    "bridged-ptm",
    "docsis",
]

VALID_DIFFSERV_MODES: tuple[str, ...] = (
    "diffserv4",
    "diffserv3",
    "diffserv8",
    "besteffort",
    "voice",
)

OVERHEAD_BYTES: dict[str, int] = {
    "none": 0,
    "ethernet": 38,
    "pppoe-ptm": 30,
    "pppoe-llc": 40,
    "bridged-ptm": 22,
    "docsis": 18,
}


@dataclass
class WanSqmConfig:

    enabled: bool = False
    interface: str = "eth0"
    upload_kbps: int = 0
    download_kbps: int = 0
    diffserv: str = "diffserv4"
    overhead_preset: str = "ethernet"
    nat: bool = True
    wash: bool = True
    ack_filter: bool = False
    autorate_ingress: bool = False

    def validate(self) -> None:
        if not _IFNAME_RE.match(self.interface):
            raise ValidationError(f"Invalid WAN interface name: {self.interface}")
        if self.enabled:
            if not 100 <= int(self.upload_kbps) <= 10_000_000:
                raise ValidationError(
                    "upload_kbps must be between 100 and 10000000 when enabled"
                )
            if (
                int(self.download_kbps) < 0
                or (0 < int(self.download_kbps) < 100)
                or int(self.download_kbps) > 10_000_000
            ):
                raise ValidationError(
                    "download_kbps must be 0 (disabled) or between 100 and 10000000"
                )
        if self.diffserv not in VALID_DIFFSERV_MODES:
            raise ValidationError(
                f"Unsupported RFC 4594 diffserv profile: {self.diffserv}"
            )
        if self.overhead_preset not in OVERHEAD_BYTES:
            raise ValidationError(
                f"Unsupported overhead_preset: {self.overhead_preset}"
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WanSqmConfig:
        return cls(
            enabled=bool(data.get("enabled", False)),
            interface=str(data.get("interface", "eth0")),
            upload_kbps=int(data.get("upload_kbps", 0)),
            download_kbps=int(data.get("download_kbps", 0)),
            diffserv=str(data.get("diffserv", "diffserv4")),
            overhead_preset=str(data.get("overhead_preset", "ethernet")),
            nat=bool(data.get("nat", True)),
            wash=bool(data.get("wash", True)),
            ack_filter=bool(data.get("ack_filter", False)),
            autorate_ingress=bool(data.get("autorate_ingress", False)),
        )


async def read_saved_config() -> WanSqmConfig:
    (raw,) = await db.mget_confirmed_records([_REDIS_KEY])
    if raw is None:
        return WanSqmConfig()
    data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
    if not isinstance(data, dict) or type(data.get("enabled", False)) is not bool:
        raise ValueError("Invalid WAN SQM settings")
    config = WanSqmConfig.from_dict(data)
    config.validate()
    return config


class WanSqmManager:

    def __init__(self) -> None:
        self._config: WanSqmConfig | None = None
        self._active_backend: str = "none"

    def build_cake_egress_command(self, cfg: WanSqmConfig) -> list[str]:
        cmd = [
            "tc",
            "qdisc",
            "replace",
            "dev",
            cfg.interface,
            "root",
            "cake",
            "bandwidth",
            f"{cfg.upload_kbps}kbit",
            cfg.diffserv,
            "dual-srchost",
        ]
        if cfg.nat:
            cmd.append("nat")
        if cfg.wash:
            cmd.append("wash")
        if cfg.ack_filter:
            cmd.append("ack-filter")
        overhead = OVERHEAD_BYTES.get(cfg.overhead_preset, 0)
        if overhead > 0:
            cmd.extend(["overhead", str(overhead), "mpu", "64"])
        return cmd

    def build_cake_ingress_commands(self, cfg: WanSqmConfig) -> list[list[str]]:
        overhead = OVERHEAD_BYTES.get(cfg.overhead_preset, 0)
        cake_cmd = [
            "tc",
            "qdisc",
            "replace",
            "dev",
            WAN_SQM_IFB,
            "root",
            "cake",
            "bandwidth",
            f"{cfg.download_kbps}kbit",
            cfg.diffserv,
            "dual-dsthost",
            "ingress",
        ]
        if cfg.nat:
            cake_cmd.append("nat")
        if cfg.wash:
            cake_cmd.append("wash")
        if cfg.autorate_ingress:
            cake_cmd.append("autorate-ingress")
        if overhead > 0:
            cake_cmd.extend(["overhead", str(overhead), "mpu", "64"])

        return [
            ["ip", "link", "add", "name", WAN_SQM_IFB, "type", "ifb"],
            ["ip", "link", "set", "dev", WAN_SQM_IFB, "up"],
            [
                "tc",
                "qdisc",
                "replace",
                "dev",
                cfg.interface,
                "handle",
                "ffff:",
                "ingress",
            ],
            [
                "tc",
                "filter",
                "replace",
                "dev",
                cfg.interface,
                "parent",
                "ffff:",
                "protocol",
                "all",
                "prio",
                "10",
                "matchall",
                "action",
                "mirred",
                "egress",
                "redirect",
                "dev",
                WAN_SQM_IFB,
            ],
            cake_cmd,
        ]

    def build_fq_codel_fallback_commands(self, cfg: WanSqmConfig) -> list[list[str]]:
        return [
            [
                "tc",
                "qdisc",
                "replace",
                "dev",
                cfg.interface,
                "root",
                "handle",
                "1:",
                "htb",
                "default",
                "10",
            ],
            [
                "tc",
                "class",
                "replace",
                "dev",
                cfg.interface,
                "parent",
                "1:",
                "classid",
                "1:10",
                "htb",
                "rate",
                f"{cfg.upload_kbps}kbit",
                "ceil",
                f"{cfg.upload_kbps}kbit",
                "quantum",
                "1514",
            ],
            [
                "tc",
                "qdisc",
                "replace",
                "dev",
                cfg.interface,
                "parent",
                "1:10",
                "handle",
                "100:",
                "fq_codel",
                "ecn",
            ],
        ]

    async def apply(self, config: WanSqmConfig | dict[str, Any]) -> dict[str, Any]:
        cfg = (
            config
            if isinstance(config, WanSqmConfig)
            else WanSqmConfig.from_dict(config)
        )
        cfg.validate()

        if not cfg.enabled:
            await self.teardown(cfg.interface)
            self._config = cfg
            self._active_backend = "none"
            await db.set(_REDIS_KEY, json.dumps(cfg.to_dict()))
            return {
                "applied": True,
                "backend": "none",
                "config": cfg.to_dict(),
            }

        backend = "cake"
        try:
            await self._exec(self.build_cake_egress_command(cfg))
        except Exception as cake_err:
            _logger.warning(
                f"sch_cake unavailable on {cfg.interface} ({cake_err}); falling back to RFC 8290 htb+fq_codel"
            )
            backend = "fq_codel"
            await self._exec(
                ["tc", "qdisc", "del", "dev", cfg.interface, "root"], check=False
            )
            for cmd in self.build_fq_codel_fallback_commands(cfg):
                await self._exec(cmd)

        if backend == "cake" and cfg.download_kbps >= 100:
            cmds = self.build_cake_ingress_commands(cfg)
            await self._exec(cmds[0], check=False)
            for cmd in cmds[1:]:
                await self._exec(cmd)
        else:
            await self._exec(
                ["tc", "qdisc", "del", "dev", cfg.interface, "ingress"], check=False
            )
            await self._exec(
                ["tc", "qdisc", "del", "dev", WAN_SQM_IFB, "root"], check=False
            )

        self._config = cfg
        self._active_backend = backend
        await db.set(_REDIS_KEY, json.dumps(cfg.to_dict()))
        return {
            "applied": True,
            "backend": backend,
            "config": cfg.to_dict(),
        }

    async def teardown(self, interface: str | None = None) -> None:
        iface = interface or (self._config.interface if self._config else "eth0")
        if not _IFNAME_RE.match(iface):
            raise ValidationError(f"Invalid interface name: {iface}")
        await self._exec(["tc", "qdisc", "del", "dev", iface, "root"], check=False)
        await self._exec(["tc", "qdisc", "del", "dev", iface, "ingress"], check=False)
        await self._exec(
            ["tc", "qdisc", "del", "dev", WAN_SQM_IFB, "root"], check=False
        )
        self._active_backend = "none"

    async def get_status(self) -> dict[str, Any]:
        if self._config is None:
            raw = await db.get(_REDIS_KEY)
            if raw:
                try:
                    self._config = WanSqmConfig.from_dict(json.loads(raw))
                except Exception:
                    self._config = WanSqmConfig()
            else:
                self._config = WanSqmConfig()

        qdisc_out = await self._exec(
            ["tc", "-s", "qdisc", "show", "dev", self._config.interface], check=False
        )
        return {
            "config": self._config.to_dict(),
            "active_backend": self._active_backend,
            "qdisc_stats": qdisc_out,
        }

    async def _exec(self, cmd: list[str], check: bool = True) -> str:
        from api.infrastructure.system.privileged import priv_command_argv
        from api.infrastructure.system.subprocess_manager import (
            run_command_with_timeout,
        )

        if cmd and cmd[0] in ("tc", "ip"):
            exec_cmd = priv_command_argv(cmd[0], *cmd[1:])
        else:
            exec_cmd = ["doas"] + cmd
        rc, stdout, stderr = await run_command_with_timeout(exec_cmd, timeout=15.0)
        if check and rc != 0:
            err = stderr.decode(errors="replace").strip() if stderr else "tc failed"
            raise NetworkError(f"Command {' '.join(cmd)} failed: {err}")
        return stdout.decode(errors="replace").strip() if stdout else ""


wan_sqm_manager = WanSqmManager()
