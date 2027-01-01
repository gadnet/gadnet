import ipaddress
import json
import os
import select
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

OLD, NEW = "2001:4860:100::", "2001:4860:200::"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True, **kwargs)


def ip(*args):
    return run("/sbin/ip", *args)


def opt(kind, value):
    return struct.pack("!HH", kind, len(value)) + value


def options(data):
    result = {}
    while len(data) >= 4:
        kind, length = struct.unpack("!HH", data[:4])
        if len(data) < 4 + length:
            raise ValueError("Truncated DHCPv6 option")
        result.setdefault(kind, []).append(data[4 : 4 + length])
        data = data[4 + length :]
    return result


def ra_parse(data):
    if len(data) < 16 or data[0] != 134:
        return None
    result = {
        "flags": data[5],
        "lifetime": struct.unpack("!H", data[6:8])[0],
        "pio": [],
        "rdnss": [],
        "dnssl": [],
    }
    offset = 16
    while offset + 2 <= len(data):
        kind, length = data[offset : offset + 2]
        width = length * 8
        if not width or offset + width > len(data):
            raise ValueError("Invalid RA option")
        value = data[offset : offset + width]
        if kind == 3:
            result["pio"].append(
                {
                    "prefix": str(ipaddress.IPv6Address(value[16:32])),
                    "flags": value[3],
                    "valid": struct.unpack("!I", value[4:8])[0],
                    "preferred": struct.unpack("!I", value[8:12])[0],
                }
            )
        elif kind == 25:
            result["rdnss"] += [
                str(ipaddress.IPv6Address(value[i : i + 16]))
                for i in range(8, len(value), 16)
            ]
        elif kind == 31:
            result["dnssl"].append(value[8:].hex())
        offset += width
    return result


def client():
    print('"ready"', flush=True)
    for line in sys.stdin:
        command = json.loads(line)
        if command[0] == "start":
            ip("link", "set", "eth0", "up")
            for address in ("fe80::20", OLD + "20", NEW + "20", NEW + "30"):
                ip("-6", "addr", "add", address + "/64", "dev", "eth0", "nodad")
            print('"started"', flush=True)
        elif command[0] == "query":
            source, transport = command[1:]
            index = socket.if_nametoindex("eth0")
            question = (
                struct.pack("!HHHHHH", 1234, 0x100, 1, 0, 0, 0)
                + b"\x06policy\x04test\0"
                + struct.pack("!HH", 1, 1)
            )
            kind = socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM
            with socket.socket(socket.AF_INET6, kind) as sock:
                sock.settimeout(3)
                sock.bind(
                    (
                        source,
                        0,
                        0,
                        index if ipaddress.IPv6Address(source).is_link_local else 0,
                    )
                )
                if transport == "tcp":
                    sock.connect(("fe80::1", 5335, 0, index))
                    sock.sendall(struct.pack("!H", len(question)) + question)
                    length = struct.unpack("!H", sock.recv(2, socket.MSG_WAITALL))[0]
                    answer = sock.recv(length, socket.MSG_WAITALL)
                else:
                    sock.sendto(question, ("fe80::1", 5335, 0, index))
                    answer, _ = sock.recvfrom(8192)
                assert answer[:2] == struct.pack("!H", 1234)
                print(
                    json.dumps(
                        {
                            "rcode": answer[3] & 15,
                            "answers": struct.unpack("!H", answer[6:8])[0],
                            "source": sock.getsockname()[0],
                        }
                    ),
                    flush=True,
                )
        elif command[0] == "run":
            process = subprocess.run(
                command[1:], text=True, capture_output=True, timeout=12
            )
            print(
                json.dumps(
                    {
                        "rc": process.returncode,
                        "stdout": process.stdout,
                        "stderr": process.stderr,
                    }
                ),
                flush=True,
            )
        elif command[0] == "ra":
            result = []
            with socket.socket(
                socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6
            ) as sock:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT, 1)
                index = socket.if_nametoindex("eth0")
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
                sock.sendto(
                    struct.pack("!BBHI", 133, 0, 0, 0), ("ff02::2", 0, 0, index)
                )
                deadline = time.monotonic() + command[1]
                while time.monotonic() < deadline:
                    sock.settimeout(max(0.1, deadline - time.monotonic()))
                    try:
                        data, aux, _, addr = sock.recvmsg(4096, 256)
                    except TimeoutError:
                        break
                    ra = ra_parse(data)
                    if ra:
                        ra["source"] = addr[0]
                        ra["hop"] = next(
                            (
                                struct.unpack("@i", value)[0]
                                for level, kind, value in aux
                                if kind == socket.IPV6_HOPLIMIT
                            ),
                            None,
                        )
                        result.append(ra)
                        if len(result) >= 2:
                            break
            print(json.dumps(result), flush=True)
        elif command[0] == "ra-helper":
            with socket.socket(
                socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6
            ) as sock:
                sock.settimeout(8)
                print('"ra-ready"', flush=True)
                while True:
                    packet, _ = sock.recvfrom(8192)
                    ra = ra_parse(packet)
                    if ra and any(
                        p["prefix"] == OLD and p["preferred"] == 0 for p in ra["pio"]
                    ):
                        print(json.dumps(ra), flush=True)
                        break


def server():
    (Path(__file__).parent / "dhcp-events.jsonl").write_text("")
    print('"ready"', flush=True)
    assert json.loads(sys.stdin.readline())[0] == "start"
    ip("link", "set", "eth0", "up")
    ip("-6", "addr", "add", "fe80::1/64", "dev", "eth0", "nodad")
    index = socket.if_nametoindex("eth0")
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"eth0\0")
    sock.setsockopt(
        socket.IPPROTO_IPV6,
        socket.IPV6_JOIN_GROUP,
        socket.inet_pton(socket.AF_INET6, "ff02::1:2") + struct.pack("@I", index),
    )
    sock.bind(("::", 547))
    raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    raw.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    raw.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    phase, last_ra = "old", 0
    prefix_length = int(os.getenv("CE_PROBE_PD_LENGTH", "56"))
    valid_lifetime = int(os.getenv("CE_PROBE_PD_VALID", "90"))
    preferred_lifetime = int(os.getenv("CE_PROBE_PD_PREFERRED", "60"))
    print('"started"', flush=True)
    while True:
        if time.monotonic() - last_ra >= 2:
            raw.sendto(
                struct.pack("!BBHBBHII", 134, 0, 0, 64, 0xC0, 1800, 0, 0),
                ("ff02::1", 0, 0, index),
            )
            last_ra = time.monotonic()
        ready, _, _ = select.select([sock, sys.stdin], [], [], 0.2)
        if sys.stdin in ready:
            phase = json.loads(sys.stdin.readline())[0]
            print(json.dumps(phase), flush=True)
        if sock not in ready:
            continue
        data, address = sock.recvfrom(8192)
        kind, transaction = data[0], data[1:4]
        if kind not in (1, 3, 5, 6, 11):
            continue
        request = options(data[4:])
        payload = opt(2, bytes.fromhex("00030001aabbccddeeff")) + opt(1, request[1][0])
        if 3 in request:
            payload += opt(
                3,
                request[3][0][:4]
                + struct.pack("!II", 15, 25)
                + opt(
                    5,
                    socket.inet_pton(socket.AF_INET6, "2001:db8:ffff::10")
                    + struct.pack("!II", 60, 90),
                ),
            )
        if 25 in request:
            entries = (
                [(OLD, preferred_lifetime, valid_lifetime)]
                if phase == "old"
                else (
                    [(OLD, 0, 60), (NEW, 60, 90)]
                    if phase == "overlap"
                    else [(OLD, 0, 0), (NEW, 60, 90)]
                )
            )
            prefix_data = b"".join(
                opt(
                    26,
                    struct.pack("!IIB", pref, valid, prefix_length)
                    + socket.inet_pton(socket.AF_INET6, prefix),
                )
                for prefix, pref, valid in entries
            )
            payload += opt(
                25, request[25][0][:4] + struct.pack("!II", 15, 25) + prefix_data
            )
        payload += opt(23, socket.inet_pton(socket.AF_INET6, "2001:db8:ffff::53"))
        sock.sendto(bytes([2 if kind == 1 else 7]) + transaction + payload, address)
        with open(Path(__file__).parent / "dhcp-events.jsonl", "a") as out:
            out.write(
                json.dumps(
                    {
                        "message": kind,
                        "phase": phase,
                        "duid": request[1][0].hex(),
                        "ia_pd": 25 in request,
                        "ia_na": 3 in request,
                    }
                )
                + "\n"
            )


def rpc(process, command, timeout=35):
    process.stdin.write(json.dumps(command) + "\n")
    process.stdin.flush()
    if not select.select([process.stdout], [], [], timeout)[0]:
        raise TimeoutError(f"Child RPC timed out: {command}")
    line = process.stdout.readline()
    if not line:
        raise RuntimeError(f"Child exited: {command}")
    return json.loads(line)


def addresses():
    return json.loads(ip("-j", "-6", "addr", "show", "dev", "br-lan").stdout)


def wait_prefixes(wanted, timeout=40, absent=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        snapshot = addresses()
        found = {
            str(
                ipaddress.IPv6Network(a["local"] + "/64", strict=False).network_address
            ): a
            for row in snapshot
            for a in row["addr_info"]
            if a["scope"] == "global"
            and not a.get("tentative")
            and not a.get("dadfailed")
        }
        if wanted.issubset(found) and not (set(absent or ()) & set(found)):
            return found
        time.sleep(0.3)
    raise AssertionError(f"Missing PD prefixes {wanted}: {snapshot}")


def parent():
    assert os.readlink("/proc/self/ns/net") != os.readlink(
        "/proc/1/ns/net"
    ), "Use unshare -mn"
    assert os.readlink("/proc/self/ns/mnt") != os.readlink(
        "/proc/1/ns/mnt"
    ), "Use unshare -mn"
    run("mount", "--make-rprivate", "/")
    for target in ("/run", "/var/lib"):
        run("mount", "-t", "tmpfs", "-o", "mode=0755", "ce-test", target)
    Path("/var/lib/dhcpcd").mkdir()
    for target, entry in (
        (
            "/etc/passwd",
            "dhcpcd:x:65532:65532:DHCP test:/var/lib/dhcpcd:/sbin/nologin\n",
        ),
        ("/etc/group", "dhcpcd:x:65532:\n"),
    ):
        private = Path("/run") / (Path(target).name + "-ce-probe")
        private.write_text(Path(target).read_text() + entry)
        run("mount", "--bind", str(private), target)
    os.chown("/var/lib/dhcpcd", 65532, 65532)
    work = Path(__file__).parent
    fixture = json.loads((work / "ipv6-ce-fixture.json").read_text())
    processes, logs = [], []
    result = {}

    def spawn(args, name):
        log = open(work / (name + ".log"), "w")
        logs.append(log)
        process = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
        processes.append(process)
        return process

    try:
        for mode in ("server", "client"):
            process = subprocess.Popen(
                ["unshare", "-n", sys.executable, __file__, "--" + mode],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
            processes.append(process)
            assert json.loads(process.stdout.readline()) == "ready"
            if mode == "server":
                server_process = process
            else:
                client_process = process
        ip("link", "set", "lo", "up")
        ip("link", "add", "ce-wan", "type", "veth", "peer", "name", "ce-server")
        ip("link", "set", "ce-server", "netns", str(server_process.pid))
        run(
            "nsenter",
            "-t",
            str(server_process.pid),
            "-n",
            "/sbin/ip",
            "link",
            "set",
            "ce-server",
            "name",
            "eth0",
        )
        ip("link", "add", "br-lan", "type", "bridge")
        ip("link", "set", "br-lan", "addrgenmode", "none")
        Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1")
        Path("/proc/sys/net/ipv6/conf/br-lan/accept_ra").write_text("0")
        ip("link", "add", "ce-lan", "type", "veth", "peer", "name", "ce-client")
        ip("link", "set", "ce-lan", "master", "br-lan")
        ip("link", "set", "ce-client", "netns", str(client_process.pid))
        run(
            "nsenter",
            "-t",
            str(client_process.pid),
            "-n",
            "/sbin/ip",
            "link",
            "set",
            "ce-client",
            "name",
            "eth0",
        )
        for interface in ("ce-wan", "br-lan", "ce-lan"):
            ip("link", "set", interface, "up")
        ip("-6", "addr", "add", "fe80::1/64", "dev", "br-lan", "nodad")
        rpc(server_process, ["start"])
        rpc(client_process, ["start"])
        config = work / "dhcpcd.conf"
        config.write_text(fixture["dhcpcd"])
        binary = str(work / "pkg/sbin/dhcpcd")
        dhcp = spawn([binary, "-6", "-B", "-d", "-f", str(config)], "dhcpcd")
        if "--dhcp-only" in sys.argv:
            length = int(os.getenv("CE_PROBE_PD_LENGTH", "56"))
            if length > 64:
                time.sleep(8)
                snapshot = addresses()
                assert not any(
                    a["scope"] == "global" for row in snapshot for a in row["addr_info"]
                ), snapshot
                profile = {"delegated_length": length, "no_usable_lan_prefix": True}
            else:
                profile = {"delegated_length": length, "lan": wait_prefixes({OLD})}
            print(json.dumps({"status": "PASS", **profile}, indent=2), flush=True)
            return
        first = wait_prefixes({OLD})
        result["dhcp_initial"] = first
        wan = json.loads(ip("-j", "-6", "addr", "show", "dev", "ce-wan").stdout)
        assert any(
            a["local"] == "2001:db8:ffff::10" for row in wan for a in row["addr_info"]
        ), wan
        result["ia_na_address"] = "2001:db8:ffff::10"
        dnsconf = work / "dnsmasq-probe.conf"
        dnsconf.write_text(
            "port=0\nno-resolv\nno-hosts\nbind-interfaces\ninterface=br-lan\nuser=root\ndhcp-leasefile=/run/ce-dnsmasq.leases\n"
            + fixture["dnsmasq"]
        )
        run("dnsmasq", "--test", "--conf-file=" + str(dnsconf))
        dnsmasq = spawn(
            [
                "dnsmasq",
                "--keep-in-foreground",
                "--pid-file=/run/ce-dnsmasq.pid",
                "--conf-file=" + str(dnsconf),
            ],
            "dnsmasq",
        )
        initial_ra = rpc(client_process, ["ra", 12], 15)
        assert initial_ra, "No dnsmasq RA"
        result["initial_ra"] = initial_ra
        rpc(server_process, ["overlap"])
        run(binary, "-n", "ce-wan")
        overlap = wait_prefixes({OLD, NEW})
        assert overlap[OLD]["preferred_life_time"] == 0, overlap
        result["dhcp_overlap"] = overlap
        dnsmasq.terminate()
        dnsmasq.wait(timeout=5)
        dnsmasq = spawn(
            [
                "dnsmasq",
                "--keep-in-foreground",
                "--pid-file=/run/ce-dnsmasq.pid",
                "--conf-file=" + str(dnsconf),
            ],
            "dnsmasq-overlap",
        )
        overlap_ra = rpc(client_process, ["ra", 12], 15)
        result["overlap_ra"] = overlap_ra
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "ce_router_helper", work / "ipv6-ce-helper.py"
        )
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        assert rpc(client_process, ["ra-helper"]) == "ra-ready"
        snapshot = helper.prefix_snapshot(addresses())
        helper.advertise_withdrawals("br-lan", [], 90, snapshot)
        assert select.select([client_process.stdout], [], [], 10)[0]
        deprecated_ra = json.loads(client_process.stdout.readline())
        result["helper_deprecation_ra"] = deprecated_ra
        assert any(
            p["prefix"] == OLD and p["preferred"] == 0 and 0 < p["valid"] <= 60
            for p in deprecated_ra["pio"]
        ), deprecated_ra
        assert any(
            p["prefix"] == NEW and 0 < p["valid"] <= 90
            for ra in overlap_ra
            for p in ra["pio"]
        ), overlap_ra
        for ra in [*initial_ra, *overlap_ra]:
            assert ra["hop"] == 255
            assert ipaddress.IPv6Address(ra["source"].split("%")[0]).is_link_local
            assert "fe80::1" in ra["rdnss"] and ra["dnssl"], ra
            assert all(p["valid"] <= 90 and p["preferred"] <= 60 for p in ra["pio"]), ra
        ub = work / "unbound-probe.conf"
        ub.write_text("""server:
    username: ""
    chroot: ""
    directory: "/tmp"
    pidfile: "/run/ce-unbound.pid"
    use-syslog: no
    interface: fe80::1%br-lan@5335
    interface: 2001:4860:200::1@5335
    do-ip4: no
    module-config: "iterator"
    define-tag: "admin guest"
    access-control: ::0/0 refuse
    access-control: 2001:4860:100::20/128 allow
    access-control: 2001:4860:200::20/128 allow
    access-control: 2001:4860:200::30/128 allow
    access-control: fe80::20/128 allow
    access-control-tag: 2001:4860:100::20/128 "guest"
    access-control-tag: 2001:4860:200::20/128 "guest"
    access-control-tag: fe80::20/128 "guest"
    access-control-tag: 2001:4860:200::30/128 "admin"
    access-control-tag-action: 2001:4860:100::20/128 "guest" always_nxdomain
    access-control-tag-action: 2001:4860:200::20/128 "guest" always_nxdomain
    access-control-tag-action: fe80::20/128 "guest" always_nxdomain
    local-zone: "policy.test." static
    local-zone-tag: "policy.test." "admin guest"
    local-data: "policy.test. IN A 192.0.2.123"
""")
        run("unbound-checkconf", str(ub))
        spawn(["unbound", "-d", "-c", str(ub)], "unbound")
        time.sleep(1)
        queries = {}
        for address in (OLD + "20", NEW + "20", "fe80::20", NEW + "30"):
            expected = 0 if address.endswith("::30") else 3
            for transport in ("udp", "tcp"):
                reply = rpc(client_process, ["query", address, transport])
                assert reply["rcode"] == expected, reply
                if expected == 0:
                    assert reply["answers"] > 0, reply
                queries[address + "/" + transport] = reply
        result["unbound_scoped_dns_tags"] = queries
        rpc(server_process, ["new"])
        run(binary, "-n", "ce-wan")
        final = wait_prefixes({NEW}, absent={OLD})
        result["dhcp_final"] = final
        deadline = time.monotonic() + 20
        while True:
            events = [
                json.loads(line)
                for line in (work / "dhcp-events.jsonl").read_text().splitlines()
            ]
            if (
                any(event["message"] == 5 for event in events)
                or time.monotonic() >= deadline
            ):
                break
            time.sleep(0.2)
        assert {1, 3, 5, 6}.issubset({event["message"] for event in events}), events
        assert len({event["duid"] for event in events}) == 1
        result["dhcp_messages"] = sorted({event["message"] for event in events})
        result["duid_stable_across_renew_rebind"] = True
        assert dhcp.poll() is None and dnsmasq.poll() is None
        print(json.dumps({"status": "PASS", **result}, indent=2), flush=True)
    except Exception:
        print(json.dumps({"status": "FAIL", "completed": result}, indent=2), flush=True)
        raise
    finally:
        for process in reversed(processes):
            process.terminate()
        for process in reversed(processes):
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        for log in logs:
            log.close()


if __name__ == "__main__":
    for argument, environment in (
        ("--pd-length", "CE_PROBE_PD_LENGTH"),
        ("--pd-valid", "CE_PROBE_PD_VALID"),
        ("--pd-preferred", "CE_PROBE_PD_PREFERRED"),
    ):
        if argument in sys.argv:
            os.environ[environment] = sys.argv[sys.argv.index(argument) + 1]
    if "--server" in sys.argv:
        server()
    elif "--client" in sys.argv:
        client()
    else:
        parent()
