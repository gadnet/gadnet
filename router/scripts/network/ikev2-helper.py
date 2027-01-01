#!/usr/bin/env python3

import asyncio
import fcntl
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile

sys.path.insert(0, "/opt/gadnet")

PROFILE = Path("/etc/gadnet-ikev2.json")
LEGACY_PROFILE = Path("/etc/gadnet/ikev2.json")
SWANCTL = Path("/etc/swanctl/conf.d/gadnet-ikev2.conf")
INTERFACE = "gdnipsec0"
XFRM_ID = 471
TABLE = "471"
PRIORITY = "100"
CONNECTION = "gadnet-ikev2"
CHAINS = {
    "G_IPSEC_INPUT": "input",
    "G_IPSEC_GUARD": "forward",
    "G_IPSEC_FORWARD": "forward",
    "G_IPSEC_OUTPUT": "output",
    "G_IPSEC_NAT": "postrouting",
}
IFNAME = re.compile(r"[A-Za-z0-9_.-]{1,15}")
DNS_ID = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
)


@dataclass(frozen=True)
class Profile:
    lan_interface: str
    peer_ip: str
    local_id: str
    peer_id: str
    local_subnet: str
    peer_subnet: str

    def __post_init__(self) -> None:
        peer = ipaddress.IPv4Address(self.peer_ip)
        local = ipaddress.IPv4Network(self.local_subnet)
        remote = ipaddress.IPv4Network(self.peer_subnet)
        forbidden = ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3")
        if any(
            local.overlaps(ipaddress.IPv4Network(net))
            or remote.overlaps(ipaddress.IPv4Network(net))
            or peer in ipaddress.IPv4Network(net)
            for net in forbidden
        ):
            raise ValueError("Invalid IPsec addresses or default traffic selector")
        if local.overlaps(remote) or peer in local or peer in remote:
            raise ValueError("Overlapping IPsec networks or endpoint")
        for value in (self.local_id, self.peer_id):
            if len(value) > 253 or not DNS_ID.fullmatch(value):
                raise ValueError(
                    "IKE identities must be exact DNS names in certificate SANs"
                )
        if self.local_id == self.peer_id:
            raise ValueError("IKE identities must be distinct")
        if not IFNAME.fullmatch(self.lan_interface):
            raise ValueError("Invalid IPsec network interface")
        if not self.lan_interface.startswith("br-") or self.lan_interface in {
            "br-admin",
            "br-guest",
            "br-isolation",
            "br-iot",
            "br-setup",
            "br-zprobe",
        }:
            raise ValueError("Choose a trusted LAN bridge")

    @classmethod
    def load(cls, path: Path) -> "Profile":
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as config:
            metadata = os.fstat(config.fileno())
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != 0
                or metadata.st_mode & 0o022
                or metadata.st_size > 4096
            ):
                raise ValueError("Unsafe IKEv2 profile")
            values = json.loads(config.read(4097))
            if not isinstance(values, dict) or not all(
                isinstance(v, str) for v in values.values()
            ):
                raise ValueError("The IKEv2 profile must contain string fields")
            values.pop("wan_interface", None)
            return cls(**values)

    def validate_interfaces(self, wan_interface: str, shared_bridge: str) -> None:
        if self.lan_interface in {"br-lan", shared_bridge}:
            raise ValueError("IKEv2 requires a dedicated LAN bridge")
        if (
            not IFNAME.fullmatch(wan_interface)
            or wan_interface in {INTERFACE, "lo"}
            or wan_interface.startswith("br-")
        ):
            raise ValueError("Invalid active WAN interface for IKEv2")

    def swanctl(self) -> str:
        return f"""connections {{
    {CONNECTION} {{
        version = 2
        remote_addrs = {self.peer_ip}
        proposals = aes256gcm16-prfsha256-ecp256
        encap = yes
        mobike = no
        dpd_delay = 30s
        reauth_time = 12h
        if_id_in = {XFRM_ID}
        if_id_out = {XFRM_ID}
        local {{
            auth = pubkey
            id = @{self.local_id}
            certs = gadnet-ikev2.pem
        }}
        remote {{
            auth = pubkey
            id = @{self.peer_id}
            cacerts = gadnet-ikev2-partner-ca.pem
            revocation = strict
        }}
        children {{
            {CONNECTION} {{
                mode = tunnel
                local_ts = {self.local_subnet}
                remote_ts = {self.peer_subnet}
                esp_proposals = aes256gcm16-ecp256
                start_action = trap
                dpd_action = trap
            }}
        }}
    }}
}}
"""

    def firewall(self, wan_interface: str) -> dict[str, list[str]]:
        from api.network.netfilter import expr

        local = expr.cidr(self.local_subnet, strict=True)
        remote = expr.cidr(self.peer_subnet, strict=True)
        wan = expr.ifname(wan_interface)
        lan = expr.ifname(self.lan_interface)
        tunnel = expr.ifname(INTERFACE)
        peer = expr.ipv4(self.peer_ip)
        outbound = f"iifname {lan} oifname {tunnel} ip saddr {local} ip daddr {remote}"
        inbound = f"iifname {tunnel} oifname {lan} ip saddr {remote} ip daddr {local}"
        return {
            "G_IPSEC_INPUT": [
                f"iifname {tunnel} counter drop",
                f"iifname {wan} ip saddr {peer} udp dport {{ 500, 4500 }} counter accept",
                f"ip saddr {peer} udp dport {{ 500, 4500 }} counter drop",
                f"iifname {wan} udp dport {{ 500, 4500 }} counter drop",
            ],
            "G_IPSEC_GUARD": [
                f"{outbound} counter return",
                f"{inbound} ct state established,related counter return",
                f"ip daddr {remote} counter drop",
                f"ip saddr {remote} counter drop",
                f"iifname {tunnel} counter drop",
                f"oifname {tunnel} counter drop",
            ],
            "G_IPSEC_FORWARD": [
                f"{outbound} ct state new,established,related counter accept",
                f"{inbound} ct state established,related counter accept",
            ],
            "G_IPSEC_OUTPUT": [
                f"ip daddr {remote} counter drop",
                f"oifname {tunnel} counter drop",
                f"oifname != {wan} ip daddr {peer} udp dport {{ 500, 4500 }} counter drop",
            ],
            "G_IPSEC_NAT": [
                f"oifname {tunnel} ip saddr {local} ip daddr {remote} counter accept",
            ],
        }


def run(*args: str, missing: bool = False) -> str:
    result = subprocess.run(
        args, capture_output=True, text=True, check=False, timeout=20
    )
    if result.returncode and not missing:
        raise RuntimeError(f"{args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def prepare_routes(profile: Profile) -> None:
    remote = ipaddress.IPv4Network(profile.peer_subnet)
    destinations = {str(remote)}
    if remote.prefixlen == 32:
        destinations.add(str(remote.network_address))
    rules = json.loads(run("ip", "-j", "-4", "rule", "show"))
    reserved = [r for r in rules if str(r.get("priority")) == PRIORITY]
    expected = [
        r
        for r in reserved
        if str(r.get("table")) == TABLE
        and (
            (
                r.get("dst") in destinations
                and r.get("dstlen", remote.prefixlen) == remote.prefixlen
            )
            or (
                r.get("dst") == str(remote.network_address)
                and r.get("dstlen") == remote.prefixlen
            )
        )
        and r.get("src") == "all"
        and set(r) <= {"priority", "src", "dst", "dstlen", "table", "protocol"}
    ]
    if reserved != expected or len(reserved) > 1:
        raise ValueError(
            "IPsec routing priority is occupied or the live profile has changed"
        )
    routes = json.loads(
        run("ip", "-j", "-4", "route", "show", "table", TABLE, missing=True) or "[]"
    )
    for route in routes:
        if route.get("type") == "blackhole" and route.get("dst") == "default":
            continue
        if route.get("dst") not in destinations or route.get("dev") != INTERFACE:
            raise ValueError("IPsec routing table is occupied")
    run("ip", "-4", "route", "replace", "blackhole", "default", "table", TABLE)
    if not reserved:
        run(
            "ip",
            "-4",
            "rule",
            "add",
            "priority",
            PRIORITY,
            "to",
            profile.peer_subnet,
            "lookup",
            TABLE,
        )
    if any(route.get("dev") == INTERFACE for route in routes):
        run(
            "ip",
            "-4",
            "route",
            "del",
            profile.peer_subnet,
            "dev",
            INTERFACE,
            "table",
            TABLE,
        )


def prepare_interface() -> None:
    links = json.loads(
        run("ip", "-j", "-d", "link", "show", "dev", INTERFACE, missing=True) or "[]"
    )
    if links:
        info = links[0].get("linkinfo", {})
        if (
            info.get("info_kind") != "xfrm"
            or int(str(info.get("info_data", {}).get("if_id", 0)), 0) != XFRM_ID
        ):
            raise ValueError("Reserved IPsec interface is occupied")
    else:
        run("ip", "link", "add", INTERFACE, "type", "xfrm", "if_id", str(XFRM_ID))
    Path(f"/proc/sys/net/ipv4/conf/{INTERFACE}/rp_filter").write_text("2\n")
    run("ip", "link", "set", "dev", INTERFACE, "up")


async def apply_firewall(profile: Profile, wan_interface: str) -> None:
    from api.network.netfilter import nft

    nft.set_runner(nft.root_wrapper_runner)
    for hook in set(CHAINS.values()):
        jumps = {
            action["jump"]["target"]
            for rule in await nft.list_chain(hook)
            for action in rule.expr
            if "jump" in action
        }
        if not {chain for chain, parent in CHAINS.items() if parent == hook} <= jumps:
            raise RuntimeError("The installed firewall is missing the IPsec dispatch")
    script = nft.NftScript()
    for chain, rules in profile.firewall(wan_interface).items():
        script.flush_chain(chain)
        for rule in rules:
            script.add_rule(chain, rule)
    await nft.apply(script)


def write_config(destination: Path, content: str) -> None:
    with NamedTemporaryFile(mode="w", dir=destination.parent, delete=False) as stream:
        path = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            path.replace(destination)
        finally:
            path.unlink(missing_ok=True)


def load_profile() -> Profile:
    try:
        return Profile.load(PROFILE)
    except FileNotFoundError:
        profile = Profile.load(LEGACY_PROFILE)
    write_config(PROFILE, json.dumps(asdict(profile), indent=2) + "\n")
    parent_fd = os.open(PROFILE.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)
    LEGACY_PROFILE.unlink(missing_ok=True)
    return profile


def main() -> None:
    args = sys.argv[1:]
    if os.geteuid() != 0 or not (
        args in (["--guard"], ["--status"]) or (len(args) == 3 and args[0] == "--apply")
    ):
        raise ValueError(
            "Run as root with --guard, --status or --apply WAN SHARED_BRIDGE"
        )
    lock_fd = os.open(
        "/run/gadnet-ikev2.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(lock_fd, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args[0] == "--status":
            print(status())
            return
        profile = load_profile()
        prepare_routes(profile)
        if args[0] == "--apply":
            activate(profile, *args[1:])


def activate(profile: Profile, wan_interface: str, shared_bridge: str) -> None:
    profile.validate_interfaces(wan_interface, shared_bridge)
    if Path("/run/gadnet-firewall-backend").read_text().strip() != "nftables":
        raise RuntimeError("IKEv2 requires the native nftables firewall")
    if not SWANCTL.parent.is_dir():
        raise RuntimeError(
            "Install strongSwan with swanctl before enabling this profile"
        )
    prepare_interface()
    write_config(SWANCTL, profile.swanctl())
    asyncio.run(apply_firewall(profile, wan_interface))
    run(
        "ip",
        "-4",
        "route",
        "replace",
        profile.peer_subnet,
        "dev",
        INTERFACE,
        "table",
        TABLE,
    )


def status() -> str:
    if not run(
        "ip", "-4", "route", "show", "table", TABLE, "dev", INTERFACE, missing=True
    ).strip():
        raise RuntimeError("Partner route via XFRM is unavailable")
    connections = run("swanctl", "--list-conns")
    if not any(line.startswith(f"{CONNECTION}:") for line in connections.splitlines()):
        raise RuntimeError("Partner connection is not loaded in charon")
    sas = run("swanctl", "--list-sas", "--ike", CONNECTION).strip()
    return f"IKEv2: {sas or 'profile loaded, no active IKE SA'}"


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        RuntimeError,
        TypeError,
        ValueError,
        subprocess.TimeoutExpired,
    ) as exc:
        sys.exit(f"IKEv2: {exc}")
