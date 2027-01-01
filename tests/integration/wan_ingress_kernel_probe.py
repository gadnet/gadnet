import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGET4 = "198.19.0.1"
TARGET6 = "fd42:ff::1"
MAC = "02:00:00:00:00:05"


def run(*args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, **kwargs)
    assert result.returncode == 0, (args, result.stdout[-2000:], result.stderr[-3000:])
    return result


CLIENT = r"""
import json,socket,sys,threading
def serve():
 s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
 s.bind(('0.0.0.0',18444));s.listen()
 while True:
  c,_=s.accept();c.sendall(b'ok');c.close()
threading.Thread(target=serve,daemon=True).start()
print('ready',flush=True)
for line in sys.stdin:
 q=json.loads(line)
 family=socket.AF_INET6 if ':' in q['target'] else socket.AF_INET
 with socket.socket(family,socket.SOCK_STREAM) as s:
  s.settimeout(.22)
  if family==socket.AF_INET6:s.bind((q['source'],0))
  try:
   s.connect((q['target'],q.get('port',8443)))
   ok=s.recv(2)==b'ok'
  except OSError:ok=False
 print(json.dumps(ok),flush=True)
"""


def shell_functions(path, names):
    source = path.read_text()
    return "\n".join(
        re.search(
            r"^" + name + r"\(\) \{[^\n]*\n.*?^\}", source, re.MULTILINE | re.DOTALL
        ).group()
        for name in names
    )


def serve(family, target):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((target, 8443))
    s.listen()

    def loop():
        while True:
            try:
                c, _ = s.accept()
                c.sendall(b"ok")
                c.close()
            except OSError:
                return

    threading.Thread(target=loop, daemon=True).start()
    return s


def main(fixtures):
    assert os.geteuid() == 0
    assert os.readlink("/proc/self/ns/net") != os.readlink(
        "/proc/1/ns/net"
    ), "must run under unshare -n"
    run("ip", "link", "set", "lo", "up")
    run("ip", "addr", "add", TARGET4 + "/32", "dev", "lo")
    run("ip", "-6", "addr", "add", TARGET6 + "/128", "dev", "lo", "nodad")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    clients = {}
    listeners = [serve(socket.AF_INET, TARGET4), serve(socket.AF_INET6, TARGET6)]
    results = []
    roles = ["br-home", "br-admin", "wan0", "raw0", "spare0", "unknown0"]
    try:
        for index, role in enumerate(roles, 1):
            p = subprocess.Popen(
                ["unshare", "-n", sys.executable, "-u", "-c", CLIENT],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            clients[role] = (index, p)
            assert p.stdout.readline().strip() == "ready"
            run(
                "ip",
                "link",
                "add",
                role,
                "type",
                "veth",
                "peer",
                "name",
                "eth0",
                "netns",
                str(p.pid),
            )
            run("ip", "link", "set", role, "up")
            run("ip", "addr", "add", f"198.18.{index}.1/24", "dev", role)
            run("ip", "-6", "addr", "add", f"fd43:{index}::1/64", "dev", role, "nodad")

            def child(*args):
                run("nsenter", "-t", str(p.pid), "-n", *args)

            child("ip", "link", "set", "lo", "up")
            child("ip", "link", "set", "eth0", "address", MAC)
            child("ip", "link", "set", "eth0", "up")
            child("ip", "addr", "add", f"198.18.{index}.2/24", "dev", "eth0")
            child(
                "ip", "-6", "addr", "add", f"fd43:{index}::2/64", "dev", "eth0", "nodad"
            )
            child(
                "ip",
                "-6",
                "addr",
                "add",
                f"fd42:5::{index + 20}/128",
                "dev",
                "eth0",
                "nodad",
            )
            child("ip", "route", "add", "default", "via", f"198.18.{index}.1")
            child("ip", "-6", "route", "add", "default", "via", f"fd43:{index}::1")
            router_mac = json.loads(
                run("ip", "-j", "link", "show", "dev", role).stdout
            )[0]["address"]
            run(
                "ip",
                "-6",
                "neigh",
                "replace",
                f"fd43:{index}::2",
                "lladdr",
                MAC,
                "nud",
                "permanent",
                "dev",
                role,
            )
            child(
                "ip",
                "-6",
                "neigh",
                "replace",
                f"fd43:{index}::1",
                "lladdr",
                router_mac,
                "nud",
                "permanent",
                "dev",
                "eth0",
            )

        def check(label, role, target, expected, port=8443):
            index, p = clients[role]
            if ":" in target:
                run(
                    "ip",
                    "-6",
                    "route",
                    "replace",
                    f"fd42:5::{index + 20}/128",
                    "via",
                    f"fd43:{index}::2",
                    "dev",
                    role,
                )
            p.stdin.write(
                json.dumps(
                    {"target": target, "port": port, "source": f"fd42:5::{index + 20}"}
                )
                + "\n"
            )
            p.stdin.flush()
            actual = json.loads(p.stdout.readline())
            results.append(
                {
                    "case": label,
                    "ingress": role,
                    "target": target,
                    "expected": expected,
                    "actual": actual,
                }
            )
            if actual != expected:
                raise AssertionError(
                    {
                        "failure": results[-1],
                        "rules": run("nft", "list", "ruleset").stdout,
                        "route": run("ip", "-6", "route").stdout,
                        "neighbours": run("ip", "-6", "neigh").stdout,
                    }
                )

        base = shell_functions(
            ROOT / "router/system/init.d/iptables-base",
            [
                "_ib_emergency_lan_ifaces",
                "_ib_nft_emergency",
                "_ib_nft_emergency_standalone",
            ],
        )
        with tempfile.TemporaryDirectory(prefix="gadnet-wan-probe-") as temporary:
            for active in ("wan0", "ppp0", "wanv100"):
                if active != "wan0":
                    run("ip", "link", "add", active, "type", "dummy")
                    run("ip", "link", "set", active, "up")
                for renderer in ("_ib_nft_emergency", "_ib_nft_emergency_standalone"):
                    for stage in ("pre_admin", "post_admin"):
                        run("nft", "flush", "ruleset")
                        program = base + f"""
nft_tmpfile() {{ mktemp {temporary}/rules.XXXXXX; }}
ewarn() {{ echo "$*" >&2; }}
NFT_SKELETON={ROOT}/router/system/nftables/gadnet.nft
BR_LAN_NAME=br-home
ADMIN_BRIDGE=br-admin
WAN_IFACE={active}
WAN_RAW_IFACE=raw0
WAN_STANDBY_DEVS=spare0
{renderer} {stage}
"""
                        run("sh", "-s", input=program)
                        label = f"{active}/{renderer}/{stage}"
                        for role in roles:
                            for target in (TARGET4, TARGET6):
                                check(
                                    label, role, target, role in {"br-home", "br-admin"}
                                )
                        check(
                            label + "/forward",
                            "br-home",
                            "198.18.3.2",
                            stage == "pre_admin",
                            18444,
                        )
                        with socket.create_connection(
                            ("198.18.3.2", 18444), timeout=1
                        ) as s:
                            assert s.recv(2) == b"ok"
                        results.append(
                            {
                                "case": label + "/wan-reply",
                                "actual": True,
                                "expected": True,
                            }
                        )

        for mode, data in fixtures.items():
            run("nft", "flush", "ruleset")
            script = [
                "add table inet probe",
                "add chain inet probe input { type filter hook input priority filter; policy drop; }",
                "add chain inet probe ZONE6_IN_ADMIN",
            ]
            script += [f"add rule inet probe ZONE6_IN_ADMIN {r}" for r in data["zone"]]
            script += [f"add rule inet probe input {r}" for r in data["dispatch"]]
            script += [
                'add rule inet probe input iifname "wan0" ip6 saddr fc00::/7 drop'
            ]
            run("nft", "-f", "-", input="\n".join(script) + "\n")
            for role in roles:
                expected = role == ("br-admin" if mode == "vlan" else "br-home")
                check(f"ipv6/{mode}", role, TARGET6, expected)

        zones = shell_functions(
            ROOT / "router/system/init.d/iptables-zones",
            ["_zn_rule", "_zn_input_ports", "_zones_nft_render"],
        )
        for setup in ("true", "false"):
            for flat in ("true", "false"):
                run("nft", "flush", "ruleset")
                run("nft", "-f", str(ROOT / "router/system/nftables/gadnet.nft"))
                program = zones + f"""
_zn_zone_lines() {{ :; }}
eerror() {{ echo "$*" >&2; }}
_ZN_IFNAME_RE='^[A-Za-z0-9_.-]{{1,15}}$'
_ZN_IPV4_RE='^[0-9.]+$'
WAN_IFACE=ppp0
BR_LAN_NAME=br-home
BR_LAN_IP={TARGET4}
CAPTIVE_PORTAL_HTTP_PORT=80
SETUP_MODE={setup}
FLAT_MODE={flat}
ZN_BASE_ABSENT=1
ZN_UP_BRIDGES='admin=br-admin'
_zones_nft_render
"""
                rendered = run("sh", "-s", input=program).stdout
                run("nft", "-f", "-", input=rendered)
                for role in roles:
                    check(
                        f"zones-no-base/setup={setup}/flat={flat}",
                        role,
                        TARGET4,
                        role == "br-home" or (role == "br-admin" and flat == "false"),
                    )
        print(json.dumps({"passed": len(results), "failed": 0, "results": results}))
    finally:
        for _, p in clients.values():
            p.terminate()
        for _, p in clients.values():
            p.wait(timeout=5)
        for s in listeners:
            s.close()


if __name__ == "__main__":
    main(json.load(sys.stdin))
