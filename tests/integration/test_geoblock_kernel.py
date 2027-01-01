import asyncio
import ipaddress
import os
import socket
import struct
import subprocess
from types import SimpleNamespace

import pytest
import pytest_asyncio

from api.network import geoblock_manager as gb
from api.network.netfilter import names, nft

pytestmark = pytest.mark.integration


def isolated_namespace():
    original = os.environ.get("GADNET_TEST_PARENT_NETNS")
    if not original or not os.path.exists("/proc/self/ns/net"):
        pytest.skip("requires an explicitly isolated network namespace")
    if original == os.readlink("/proc/self/ns/net"):
        pytest.fail("refusing to write to the original network namespace")


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


async def kernel_runner(op, args, stdin):
    argv = ["nft", "-f", "-"] if op == "nft_apply" else ["nft", "-j", "list", *args]
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await proc.communicate(stdin)
    if proc.returncode:
        raise nft.NftError(err.decode())
    return out


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    value = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while value >> 16:
        value = (value & 0xFFFF) + (value >> 16)
    return (~value) & 0xFFFF


def send_packet(source, destination):
    src, dst = ipaddress.ip_address(source), ipaddress.ip_address(destination)
    udp = struct.pack("!HHHH", 30000, 30001, 12, 0) + b"test"
    if src.version == 4:
        header = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(udp),
            123,
            0,
            64,
            17,
            0,
            src.packed,
            dst.packed,
        )
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
        protocol = 0x0800
    else:
        pseudo = src.packed + dst.packed + struct.pack("!I3xB", len(udp), 17)
        udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 0xFFFF) + udp[8:]
        header = struct.pack(
            "!IHBB16s16s", 6 << 28, len(udp), 17, 64, src.packed, dst.packed
        )
        protocol = 0x86DD
    dst_mac = bytes.fromhex("02 00 00 00 00 01")
    src_mac = bytes.fromhex("02 00 00 00 00 02")
    frame = dst_mac + src_mac + struct.pack("!H", protocol) + header + udp
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
        sender.bind(("geo-client", 0))
        sender.send(frame)


@pytest_asyncio.fixture
async def kernel(tmp_path, monkeypatch):
    isolated_namespace()
    run("ip", "link", "add", "geo-client", "type", "veth", "peer", "name", "geo-router")
    run("ip", "link", "add", "geo-sink", "type", "dummy")
    for interface, mac in (
        ("geo-client", "02:00:00:00:00:02"),
        ("geo-router", "02:00:00:00:00:01"),
    ):
        run("ip", "link", "set", interface, "address", mac)
    for interface in ("lo", "geo-client", "geo-router", "geo-sink"):
        run("ip", "link", "set", interface, "up")
    for key in ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"):
        run("sysctl", "-w", key + "=1")
    for interface in ("all", "default", "geo-router"):
        run("sysctl", "-w", "net.ipv4.conf." + interface + ".rp_filter=0")
    run("ip", "addr", "add", "192.168.99.1/24", "dev", "geo-router")
    run("ip", "-6", "addr", "add", "fd00:99::1/64", "dev", "geo-router", "nodad")
    for route in ("5.5.0.0/16", "9.9.9.0/24", "192.168.1.0/24"):
        run("ip", "route", "add", route, "dev", "geo-sink")
    for route in ("2a01::/32", "fd00:1::/64"):
        run("ip", "-6", "route", "add", route, "dev", "geo-sink")
    await kernel_runner(
        "nft_apply",
        [],
        (
            b"add table inet gadnet\n"
            b"add chain inet gadnet forward { type filter hook forward priority 0; policy accept; }\n"
            b"add chain inet gadnet GADNET_GEOBLOCK\n"
            b"add rule inet gadnet forward jump GADNET_GEOBLOCK\n"
            b'add rule inet gadnet forward counter comment "test:passed"\n'
        ),
    )
    (tmp_path / "loc.csv").write_text("geoname_id,country_iso_code\n1,RU\n")
    (tmp_path / "v4.csv").write_text(
        "network,geoname_id\n5.5.0.0/17,1\n5.5.128.0/17,1\n"
    )
    (tmp_path / "v6.csv").write_text("network,geoname_id\n2a01::/32,1\n")
    cfg = SimpleNamespace(
        GEOBLOCK_ENABLED=True,
        GEOBLOCK_COUNTRIES="RU",
        GEOBLOCK_DIRECTION="both",
        GEOBLOCK_CHAIN=names.GEOBLOCK,
        GEOBLOCK_LOCATIONS_CSV_PATH=str(tmp_path / "loc.csv"),
        GEOBLOCK_BLOCKS_V4_CSV_PATH=str(tmp_path / "v4.csv"),
        GEOBLOCK_BLOCKS_V6_CSV_PATH=str(tmp_path / "v6.csv"),
    )
    manager = gb.GeoBlockManager()
    monkeypatch.setattr(manager, "_cfg", lambda: cfg)
    overrides = {}
    monkeypatch.setattr(gb, "country_directions", lambda: overrides)
    nft.set_runner(kernel_runner)
    try:
        yield SimpleNamespace(
            manager=manager, cfg=cfg, overrides=overrides, path=tmp_path
        )
    finally:
        nft.set_runner(None)
        run("nft", "delete", "table", "inet", "gadnet")
        run("ip", "link", "delete", "geo-client")
        run("ip", "link", "delete", "geo-sink")


async def assert_packet(source, destination, dropped):
    before = await nft.list_chain(names.GEOBLOCK)
    passed_before = next(
        r.packets for r in await nft.list_chain("forward") if r.comment == "test:passed"
    )
    send_packet(source, destination)
    await asyncio.sleep(0.03)
    after = await nft.list_chain(names.GEOBLOCK)
    passed_after = next(
        r.packets for r in await nft.list_chain("forward") if r.comment == "test:passed"
    )
    assert sum(r.packets for r in after) - sum(r.packets for r in before) == int(
        dropped
    )
    assert passed_after - passed_before == int(not dropped)


async def test_real_ipv4_ipv6_direction_changes_disable_and_database_refresh(
    kernel, monkeypatch
):
    from api.admin.voice.geoblock_status import geoblock_snapshot
    from api.core import config

    for direction, outbound, inbound in (
        ("both", True, True),
        ("dst", True, False),
        ("src", False, True),
        ("none", False, False),
    ):
        kernel.overrides["RU"] = direction
        assert not (await kernel.manager.apply_geoblock()).get("error")
        for local, remote, target in (
            ("192.168.99.2", "5.5.1.2", "192.168.1.2"),
            ("fd00:99::2", "2a01::2", "fd00:1::2"),
        ):
            await assert_packet(local, remote, outbound)
            await assert_packet(remote, target, inbound)
        state = await kernel.manager.firewall_status()
        assert state["available"] and state["matches_config"], state
        with monkeypatch.context() as assistant:
            assistant.setattr(gb, "geoblock_manager", kernel.manager)
            assistant.setattr(
                config, "get_config", lambda: SimpleNamespace(network=kernel.cfg)
            )
            reply = await geoblock_snapshot("en")
        observed = reply.details["firewall"]
        assert reply.success and observed["matches_config"]
        assert observed["active_countries"] == ([] if direction == "none" else ["RU"])
        assert observed["packets"] == state["packets"]
    kernel.overrides["RU"] = "both"
    await kernel.manager.apply_geoblock()
    kernel.cfg.GEOBLOCK_ENABLED = False
    await kernel.manager.apply_geoblock()
    await assert_packet("192.168.99.2", "5.5.1.2", False)
    kernel.cfg.GEOBLOCK_ENABLED = True
    await kernel.manager.apply_geoblock()
    await assert_packet("192.168.99.2", "5.5.1.2", True)
    (kernel.path / "v4.csv").write_text("network,geoname_id\n9.9.9.0/24,1\n")
    await kernel.manager.apply_geoblock()
    await assert_packet("192.168.99.2", "5.5.1.2", False)
    await assert_packet("192.168.99.2", "9.9.9.9", True)


async def test_real_failed_update_and_failed_disable_preserve_kernel_rules(kernel):
    await kernel.manager.apply_geoblock()

    async def rejected(op, args, stdin):
        if op == "nft_apply":
            stdin += b"add rule inet gadnet GADNET_GEOBLOCK invalid-expression\n"
        return await kernel_runner(op, args, stdin)

    nft.set_runner(rejected)
    kernel.overrides["RU"] = "src"
    assert (await kernel.manager.apply_geoblock()).get("error")
    await assert_packet("192.168.99.2", "5.5.1.2", True)
    await assert_packet("fd00:99::2", "2a01::2", True)
    kernel.cfg.GEOBLOCK_ENABLED = False
    assert (await kernel.manager.apply_geoblock()).get("error")
    state = await kernel.manager.firewall_status()
    assert state["active"] and not state["matches_config"]
    nft.set_runner(kernel_runner)
    await kernel.manager.apply_geoblock()
    await assert_packet("192.168.99.2", "5.5.1.2", False)
    assert (await kernel.manager.firewall_status())["matches_config"]
