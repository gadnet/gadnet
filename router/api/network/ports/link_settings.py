from __future__ import annotations

import re
from dataclasses import dataclass

LINK_MODES: dict[str, tuple[int | None, str | None, bool]] = {
    "auto": (None, None, True),
    "10-half": (10, "half", False),
    "10-full": (10, "full", False),
    "100-half": (100, "half", False),
    "100-full": (100, "full", False),
    "1000-full": (1000, "full", True),
    "2500-full": (2500, "full", True),
    "5000-full": (5000, "full", True),
    "10000-full": (10000, "full", True),
}
MTU_MIN = 576
BRIDGE_MTU_MIN = 1280
MTU_MAX = 9216

_TOKEN_RE = re.compile(r"^(mtu|link):([0-9a-z-]+)$")


@dataclass
class LinkSettings:
    mtu: int | None = None
    link: str = "auto"

    def is_default(self) -> bool:
        return self.mtu is None and self.link == "auto"

    def to_dict(self) -> dict[str, object]:
        return {"mtu": self.mtu, "link": self.link}

    def needs_ethtool(self) -> bool:
        return self.link != "auto"

    def ethtool_args(self) -> list[str]:
        speed, duplex, autoneg = LINK_MODES[self.link]
        args = ["autoneg", "on" if autoneg else "off"]
        if speed is not None:
            args += ["speed", str(speed), "duplex", str(duplex)]
        return args


def validate(mtu: int | None, link: str) -> LinkSettings:
    if link not in LINK_MODES:
        raise ValueError(f"unknown link mode {link!r}")
    if mtu is not None and not MTU_MIN <= int(mtu) <= MTU_MAX:
        raise ValueError(f"MTU must be between {MTU_MIN} and {MTU_MAX}")
    return LinkSettings(mtu=int(mtu) if mtu is not None else None, link=link)


def parse_value(raw: str) -> LinkSettings | None:
    mtu: int | None = None
    link = "auto"
    for token in raw.split(","):
        m = _TOKEN_RE.match(token.strip())
        if not m:
            continue
        key, value = m.groups()
        if key == "mtu" and value.isdigit():
            mtu = int(value)
        elif key == "link" and value in LINK_MODES:
            link = value
    try:
        return validate(mtu, link)
    except ValueError:
        return None


def format_value(settings: LinkSettings) -> str:
    parts = []
    if settings.mtu is not None:
        parts.append(f"mtu:{settings.mtu}")
    if settings.link != "auto":
        parts.append(f"link:{settings.link}")
    return ",".join(parts)


def parse_all(raw: str | None) -> dict[str, LinkSettings]:
    from .store import normalise_mac

    out: dict[str, LinkSettings] = {}
    for token in str(raw or "").split():
        mac, sep, value = token.partition("=")
        if not sep:
            continue
        try:
            key = normalise_mac(mac)
        except ValueError:
            continue
        parsed = parse_value(value)
        if parsed and not parsed.is_default():
            out[key] = parsed
    return out


def format_all(settings: dict[str, LinkSettings]) -> str:
    return " ".join(
        f"{mac}={format_value(s)}"
        for mac, s in sorted(settings.items())
        if not s.is_default()
    )


def read_saved() -> dict[str, LinkSettings]:
    from ...core.config import _find_system_conf_path, _read_system_conf
    from .store import LINK_KEY

    path = _find_system_conf_path()
    if not path:
        raise FileNotFoundError("system.conf is unavailable")
    return parse_all(_read_system_conf(path).get(LINK_KEY))
