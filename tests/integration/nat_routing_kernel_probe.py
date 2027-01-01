import json
import os
import queue
import socket
import subprocess
import sys
import threading
from pathlib import Path


def load_production_renderers(root):
    import ast
    import importlib.util
    import ipaddress
    import types
    from dataclasses import dataclass

    expression_path = root / "router/api/network/netfilter/expr.py"
    spec = importlib.util.spec_from_file_location("_nat_probe_expr", expression_path)
    expressions = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(expressions)
    source = root / "router/api/network/dynamic_hairpin.py"
    selected_names = {"Mapping", "mappings_from_dump", "rules_for", "nft_rules_for"}
    selected = [
        node
        for node in ast.parse(source.read_text()).body
        if isinstance(node, (ast.ClassDef, ast.FunctionDef))
        and node.name in selected_names
    ]
    assert len(selected) == len(selected_names), "Production renderer layout changed"
    module = types.ModuleType("_nat_probe_renderers")
    sys.modules[module.__name__] = module
    module.__dict__.update(ipaddress=ipaddress, dataclass=dataclass, E=expressions)
    exec(  # noqa: S102
        compile(ast.Module(body=selected, type_ignores=[]), str(source), "exec"),
        module.__dict__,
    )
    return module


def run(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=15)


async def pre_subscription_snat_probe(root, renderers):
    import asyncio
    import contextlib
    import importlib

    sys.path.insert(0, str(root / "router/scripts/network"))
    module = importlib.import_module("conntrack-broker")
    instance = module.SnapshotBroker()
    watcher = asyncio.create_task(instance.watch_events())
    try:
        for _ in range(200):
            if instance.events_healthy:
                break
            await asyncio.sleep(0.01)
        assert instance.events_healthy
        _, raw = await instance.get_snapshot("ipv4")
        arguments = (["10.80.0.0/24"], {"198.18.0.1"}, 1000)
        native_mappings = renderers.mappings_from_dump(raw.decode("ascii"), *arguments)
        cli_mappings = renderers.mappings_from_dump(
            run("conntrack", "-L", "-f", "ipv4", "-o", "extended").stdout,
            *arguments,
        )
        assert native_mappings == cli_mappings
        keys = {
            key
            for key, entry in instance.entries.items()
            if entry.source_nat
            and b"src=10.80.0.11 " in entry.line
            and b"sport=12341 " in entry.line
        }
        assert keys and keys <= instance.unobserved_snat
        apply_event = instance.apply_event
        injected_drops = 0

        def without_destroy(kind, entry):
            nonlocal injected_drops
            if kind == 0x102 and entry.key in keys:
                injected_drops += 1
                return
            apply_event(kind, entry)

        instance.apply_event = without_destroy
        run(
            "conntrack",
            "-D",
            "-f",
            "ipv4",
            "-p",
            "udp",
            "--orig-src",
            "10.80.0.11",
            "--sport",
            "12341",
        )
        await asyncio.sleep(0.05)
        missing_destroy = bool(keys & set(instance.entries))
        assert missing_destroy, "Expected the old mapping to survive the dropped event"
        await asyncio.sleep(module.CACHE_SECONDS)
        await instance.get_snapshot("ipv4")
        assert not keys.intersection(instance.entries)
        if missing_destroy:
            assert instance.dumps >= 2
        print(
            json.dumps(
                {
                    "pre_subscription_destroy_missing": missing_destroy,
                    "injected_destroy_drops": injected_drops,
                    "native_cli_mapping_parity": True,
                    "guard_dumps": instance.dumps,
                }
            ),
            flush=True,
        )
        return True
    finally:
        watcher.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await watcher


def peer(port):
    replies = queue.Queue()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, 8, 1)
    sock.setsockopt(socket.IPPROTO_IP, 10, 0)
    sock.bind(("0.0.0.0", port))

    def receive():
        while True:
            payload, ancillary, _, address = sock.recvmsg(4096, 256)
            if payload.startswith(b"Q"):
                sock.sendmsg(
                    [b"R" + json.dumps(address).encode()], ancillary, 0, address
                )
            elif payload.startswith(b"R"):
                replies.put(json.loads(payload[1:]))

    threading.Thread(target=receive, daemon=True).start()
    print("ready", flush=True)
    for line in sys.stdin:
        target, dport, size = json.loads(line)
        sock.sendto(b"Q" + b"x" * (size - 1), (target, dport))
        try:
            response = replies.get(timeout=3)
        except queue.Empty:
            response = {"timeout": True}
        print(json.dumps(response), flush=True)


def main():
    assert os.geteuid() == 0
    assert os.readlink("/proc/self/ns/net") != os.readlink(
        "/proc/1/ns/net"
    ), "Use unshare -n"
    if "--source-root" in sys.argv:
        root = Path(sys.argv[sys.argv.index("--source-root") + 1]).resolve(strict=True)
        hp = load_production_renderers(root)
    else:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        import tests.conftest  # noqa: F401

        from api.network import dynamic_hairpin as hp

    processes = []
    results = []

    def check(name, ok):
        results.append({"name": name, "passed": bool(ok)})
        print(("PASS " if ok else "FAIL ") + name, flush=True)
        assert ok, name

    def inside(p, *args, **kwargs):
        return run("nsenter", "-t", str(p.pid), "-n", *args, **kwargs)

    def probe(p, target, port, size=1):
        p.stdin.write(json.dumps([target, port, size]) + "\n")
        p.stdin.flush()
        import select

        assert select.select([p.stdout], [], [], 5)[0], "Peer timed out"
        return json.loads(p.stdout.readline())

    try:
        run("ip", "link", "set", "lo", "up")
        run("ip", "link", "add", "br-test", "type", "bridge")
        run("ip", "addr", "add", "10.80.0.1/24", "dev", "br-test")
        run("ip", "-6", "addr", "add", "fd55:80::1/64", "dev", "br-test", "nodad")
        run("ip", "link", "set", "br-test", "up")
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
        Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1")
        if "--broker-root" in sys.argv:
            Path("/proc/sys/net/netfilter/nf_conntrack_events").write_text("2")
        for index, port in enumerate((12340, 12341, 9000)):
            p = subprocess.Popen(
                ["unshare", "-n", sys.executable, __file__, "--peer", str(port)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
            processes.append(p)
            assert p.stdout.readline().strip() == "ready"
            local = f"p{index}"
            run(
                "ip",
                "link",
                "add",
                local,
                "type",
                "veth",
                "peer",
                "name",
                "eth0",
                "netns",
                str(p.pid),
            )
            if index < 2:
                run("ip", "link", "set", local, "master", "br-test")
                address, gateway = f"10.80.0.{index + 10}/24", "10.80.0.1"
                address6, gateway6 = f"fd55:80::{index + 10}/64", "fd55:80::1"
            else:
                run("ip", "addr", "add", "198.18.0.1/24", "dev", local)
                address, gateway = "198.18.0.2/24", "198.18.0.1"
                address6, gateway6 = "2001:4860:ff80::2/64", "2001:4860:ff80::1"
                run("ip", "-6", "addr", "add", gateway6 + "/64", "dev", local, "nodad")
                inside(p, "ip", "addr", "add", "198.18.0.3/24", "dev", "eth0")
            run("ip", "link", "set", local, "up")
            inside(p, "ip", "link", "set", "lo", "up")
            inside(p, "ip", "addr", "add", address, "dev", "eth0")
            inside(p, "ip", "-6", "addr", "add", address6, "dev", "eth0", "nodad")
            inside(p, "ip", "link", "set", "eth0", "up")
            inside(p, "ip", "route", "add", "default", "via", gateway)
            inside(p, "ip", "-6", "route", "add", "default", "via", gateway6)
            device = "br-test" if index < 2 else local
            router_mac = json.loads(run("ip", "-j", "link", "show", device).stdout)[0][
                "address"
            ]
            peer_mac = json.loads(inside(p, "ip", "-j", "link", "show", "eth0").stdout)[
                0
            ]["address"]
            run(
                "ip",
                "-6",
                "neigh",
                "replace",
                address6.split("/")[0],
                "lladdr",
                peer_mac,
                "dev",
                device,
                "nud",
                "permanent",
            )
            inside(
                p,
                "ip",
                "-6",
                "neigh",
                "replace",
                gateway6,
                "lladdr",
                router_mac,
                "dev",
                "eth0",
                "nud",
                "permanent",
            )
        client, target, _wan = processes
        for backend in ("nftables", "iptables"):
            run("nft", "flush", "ruleset")
            run("conntrack", "-F")
            if backend == "nftables":
                script = (
                    "add table ip probe\n"
                    "add chain ip probe pre { type nat hook prerouting priority dstnat; }\n"
                    "add chain ip probe post { type nat hook postrouting priority srcnat; }\n"
                    "add rule ip probe post oifname p2 masquerade\n"
                )
                subprocess.run(["nft", "-f", "-"], input=script, text=True, check=True)
            else:
                run(
                    "iptables",
                    "-t",
                    "nat",
                    "-A",
                    "POSTROUTING",
                    "-o",
                    "p2",
                    "-j",
                    "MASQUERADE",
                )
            observed = probe(client, "198.18.0.2", 9000)
            check(backend + " outbound SNAT and UDP reply", observed[0] == "198.18.0.1")
            second = probe(client, "198.18.0.3", 9000)
            check(
                backend + " UDP mapping stable across destinations in this topology",
                second == observed,
            )
            probe(target, "198.18.0.2", 9000)
            raw = run("conntrack", "-L", "-f", "ipv4", "-o", "extended").stdout
            mappings = hp.mappings_from_dump(
                raw, ["10.80.0.0/24"], {"198.18.0.1"}, 1000
            )
            check(backend + " discovers real conntrack mappings", len(mappings) == 2)
            if backend == "nftables":
                pre, post = hp.nft_rules_for(mappings, ["10.80.0.0/24"])
                script = "\n".join(
                    [f"add rule ip probe pre {r}" for r in pre]
                    + ["insert rule ip probe post " + r for r in reversed(post)]
                )
                subprocess.run(["nft", "-f", "-"], input=script, text=True, check=True)
            else:
                pre, post, _, _ = hp.rules_for(mappings, ["10.80.0.0/24"])
                for rule in pre:
                    run("iptables", "-t", "nat", "-A", "PREROUTING", *rule)
                for rule in reversed(post):
                    run("iptables", "-t", "nat", "-I", "POSTROUTING", "1", *rule)
            mapping = next(m for m in mappings if m.internal == "10.80.0.11")
            reflected = probe(client, mapping.external, mapping.mapped_port)
            check(
                backend + " hairpin preserves external source address AND port",
                reflected == observed,
            )
            direct = probe(client, "10.80.0.11", 12341)
            check(
                backend + " direct LAN traffic keeps internal identity",
                direct == ["10.80.0.10", 12340],
            )
            run("ip", "link", "set", "p2", "mtu", "1280")
            inside(client, "ip", "route", "flush", "cache")
            run("ip", "route", "flush", "cache")
            ttl = inside(
                client,
                "ping",
                "-n",
                "-c",
                "1",
                "-W",
                "1",
                "-t",
                "1",
                "198.18.0.2",
                check=False,
            )
            check(
                backend + " TTL expires with ICMP",
                ttl.returncode != 0 and "Time to live exceeded" in ttl.stdout,
            )
            pmtu = inside(
                client,
                "ping",
                "-n",
                "-c",
                "1",
                "-W",
                "1",
                "-M",
                "do",
                "-s",
                "1400",
                "198.18.0.2",
                check=False,
            )
            check(
                backend + " DF produces ICMP fragmentation-needed MTU 1280",
                pmtu.returncode != 0 and "mtu = 1280" in pmtu.stdout,
            )
            fragmented = probe(client, "198.18.0.3", 9000, size=1400)
            check(
                backend + " IPv4 UDP fragmentation and reassembly through NAT",
                fragmented == observed,
            )
            inside(client, "ip", "-6", "route", "flush", "cache")
            client_mac = json.loads(
                inside(client, "ip", "-j", "link", "show", "eth0").stdout
            )[0]["address"]
            bridge_mac = json.loads(run("ip", "-j", "link", "show", "br-test").stdout)[
                0
            ]["address"]
            run(
                "ip",
                "-6",
                "neigh",
                "replace",
                "fd55:80::10",
                "lladdr",
                client_mac,
                "dev",
                "br-test",
                "nud",
                "permanent",
            )
            inside(
                client,
                "ip",
                "-6",
                "neigh",
                "replace",
                "fd55:80::1",
                "lladdr",
                bridge_mac,
                "dev",
                "eth0",
                "nud",
                "permanent",
            )
            fitting6 = inside(
                client,
                "ping",
                "-6",
                "-n",
                "-c",
                "1",
                "-W",
                "2",
                "-s",
                "1232",
                "2001:4860:ff80::2",
                check=False,
            )
            if fitting6.returncode:
                print(fitting6.stdout + fitting6.stderr, flush=True)
                print(run("ip", "-6", "route").stdout, flush=True)
                print(run("ip", "-6", "neigh").stdout, flush=True)
                print(inside(_wan, "ip", "-6", "addr").stdout, flush=True)
                print(inside(client, "ip", "-6", "addr").stdout, flush=True)
                print(inside(client, "ip", "-6", "route").stdout, flush=True)
            check(
                backend + " IPv6 forwarding at MTU 1280 boundary",
                fitting6.returncode == 0,
            )
            ttl6 = inside(
                client,
                "ping",
                "-6",
                "-n",
                "-c",
                "1",
                "-W",
                "1",
                "-t",
                "1",
                "2001:4860:ff80::2",
                check=False,
            )
            check(
                backend + " IPv6 Hop Limit expires with ICMPv6",
                ttl6.returncode != 0 and "Time exceeded" in ttl6.stdout,
            )
            pmtu6 = inside(
                client,
                "ping",
                "-6",
                "-n",
                "-c",
                "1",
                "-W",
                "1",
                "-M",
                "do",
                "-s",
                "1400",
                "2001:4860:ff80::2",
                check=False,
            )
            check(
                backend + " IPv6 Packet Too Big carries MTU 1280",
                pmtu6.returncode != 0
                and "Packet too big" in pmtu6.stdout
                and "1280" in pmtu6.stdout,
            )
            run("ip", "link", "set", "p2", "mtu", "1500")
            if "--broker-root" in sys.argv:
                import asyncio

                broker_root = Path(sys.argv[sys.argv.index("--broker-root") + 1])
                check(
                    backend + " old SNAT withdrawal after deliberately dropped DESTROY",
                    asyncio.run(pre_subscription_snat_probe(broker_root, hp)),
                )
        print(json.dumps({"passed": len(results), "results": results}), flush=True)
    finally:
        if sys.exc_info()[0]:
            print(run("ip", "-4", "route").stdout, flush=True)
            print(run("nft", "list", "ruleset").stdout, flush=True)
            print(run("ip", "neigh").stdout, flush=True)
            for p in processes:
                print(inside(p, "ip", "-4", "route").stdout, flush=True)
        for p in processes:
            p.terminate()
        for p in processes:
            p.wait(timeout=5)


if __name__ == "__main__":
    peer(int(sys.argv[2])) if "--peer" in sys.argv else main()
