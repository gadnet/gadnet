import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path


def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kwargs)


assert Path("/.dockerenv").exists(), "Only run in a disposable container"
assert os.geteuid() == 0
ROOT = Path("/opt/gadnet")
INIT = ROOT / "router/system/init.d/iptables-base"
run("ip", "link", "set", "lo", "up")
for name, subnet in (("lan", 1), ("wan0", 8), ("wanraw", 9), ("wan1", 10)):
    run("ip", "netns", "add", name)
    run("ip", "link", "add", name, "type", "veth", "peer", "name", "peer")
    run("ip", "link", "set", "peer", "netns", name)
    for prefix, flag in ((f"192.0.{subnet}", "-4"), (f"fd00:{subnet}:", "-6")):
        addr = f"{prefix}.1/24" if flag == "-4" else f"{prefix}:1/64"
        peer = f"{prefix}.2/24" if flag == "-4" else f"{prefix}:2/64"
        run("ip", flag, "addr", "add", addr, "dev", name)
        run("ip", "netns", "exec", name, "ip", flag, "addr", "add", peer, "dev", "peer")
    run("ip", "link", "set", name, "up")
    run("ip", "netns", "exec", name, "ip", "link", "set", "peer", "up")
    run("ip", "netns", "exec", name, "ip", "link", "set", "lo", "up")
time.sleep(2)

listeners = []


def echo_udp(sock):
    while True:
        data, addr = sock.recvfrom(4096)
        sock.sendto(data, addr)


def echo_tcp(sock):
    def serve(conn):
        try:
            with conn:
                while data := conn.recv(4096):
                    conn.sendall(data)
        except OSError:
            pass

    while True:
        conn, _ = sock.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
    for port in (53, 5335):
        for typ in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            sock = socket.socket(family, typ)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((address, port))
            if typ == socket.SOCK_STREAM:
                sock.listen(128)
            listeners.append(sock)
            threading.Thread(
                target=echo_udp if typ == socket.SOCK_DGRAM else echo_tcp,
                args=(sock,),
                daemon=True,
            ).start()

CLIENT = r"""
import json,socket,sys,time
address,proto,port,count=sys.argv[1:]
family=socket.AF_INET6 if ':' in address else socket.AF_INET
ok=0
if proto=='udp':
 s=socket.socket(family,socket.SOCK_DGRAM);s.settimeout(.025)
 for i in range(int(count)):
  s.sendto(b'guard-probe',(address,int(port)))
  try: s.recvfrom(4096);ok+=1
  except socket.timeout: pass
elif proto=='tcpstream':
 s=socket.socket(family,socket.SOCK_STREAM);s.settimeout(.025)
 s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
 s.connect((address,int(port)))
 for i in range(int(count)):
  s.sendall(b'x')
  try:
   if s.recv(1):ok+=1
  except socket.timeout: pass
 s.close()
else:
 for i in range(int(count)):
  s=socket.socket(family,socket.SOCK_STREAM);s.settimeout(.025)
  try: s.connect((address,int(port)));ok+=1
  except (TimeoutError,OSError): pass
  finally: s.close()
print(json.dumps({'accepted':ok,'sent':int(count)}))
"""


def probe(ns, address, proto, port, count):
    return json.loads(
        run(
            "ip",
            "netns",
            "exec",
            ns,
            "python3",
            "-c",
            CLIENT,
            address,
            proto,
            str(port),
            str(count),
        ).stdout
    )


results = []
run(
    "nft",
    "-f",
    "-",
    input="""
add table inet gadnet
add chain inet gadnet GADNET_DNS_GUARD
add chain inet gadnet input { type filter hook input priority filter; policy accept; }
add rule inet gadnet input jump GADNET_DNS_GUARD
add rule inet gadnet input ct state established,related accept
add rule inet gadnet input udp dport { 53, 5335 } accept
add rule inet gadnet input tcp dport { 53, 5335 } accept
""",
)
settings = """
WAN_IFACE=wan0
WAN_RAW_IFACE=wanraw
WAN_STANDBY_DEVS=wan1
DDOS_DNS_RATE=5/sec
DDOS_DNS_TCP_RATE=5/sec
DDOS_DNS_BURST=5
DDOS_DNS_TCP_BURST=5
DNS_FRONT_INPUT_RATE=5/sec
DNS_FRONT_INPUT_BURST=5
DNS_PORT=53
UNBOUND_FRONT_PORT=5335
ewarn() { echo "$*" >&2; }
"""
command = f'. "{INIT}"\n{settings}\n'
command += '_IBN_OUT=/tmp/guard.nft\n: > "$_IBN_OUT"\n_ib_dns_guard_nft\nnft -c -f "$_IBN_OUT" && nft -f "$_IBN_OUT"\n'
run("sh", "-c", command)
for address in ("192.0.1.1", "fd00:1::1"):
    for proto in ("udp", "tcp", "tcpstream"):
        for port in (53, 5335):
            time.sleep(1.1)
            data = probe("lan", address, proto, port, 40)
            assert 0 < data["accepted"] < 25, (address, proto, port, data)
            results.append(dict(address=address, proto=proto, port=port, **data))
for ns, subnet in (("wan0", 8), ("wanraw", 9), ("wan1", 10)):
    for address in (f"192.0.{subnet}.1", f"fd00:{subnet}::1"):
        for proto in ("udp", "tcp"):
            for port in (53, 5335):
                data = probe(ns, address, proto, port, 1)
                assert data["accepted"] == 0, (ns, address, proto, port)
for address in ("127.0.0.1", "::1"):
    data = json.loads(run("python3", "-c", CLIENT, address, "udp", "53", "40").stdout)
    assert data["accepted"] == 40, ("loopback", data)
for family, local, peer in (
    (socket.AF_INET, "192.0.8.1", "192.0.8.2"),
    (socket.AF_INET6, "fd00:8::1", "fd00:8::2"),
):
    server = subprocess.Popen(
        [
            "ip",
            "netns",
            "exec",
            "wan0",
            "python3",
            "-u",
            "-c",
            "import socket,sys; s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM); "
            "s.bind((sys.argv[2],9999)); print('ready',flush=True); "
            "data,addr=s.recvfrom(4096); s.sendto(data,addr)",
            str(int(family)),
            peer,
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert server.stdout.readline().strip() == "ready"
    with socket.socket(family, socket.SOCK_DGRAM) as outgoing:
        outgoing.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        outgoing.bind((local, 53))
        outgoing.settimeout(2)
        outgoing.sendto(b"upstream-reply", (peer, 9999))
        assert outgoing.recvfrom(4096)[0] == b"upstream-reply"
    assert server.wait(timeout=3) == 0
run("nft", "delete", "table", "inet", "gadnet")

print(
    json.dumps(
        {
            "status": "PASS",
            "flood_checks": results,
            "wan_checks": 24,
            "loopback_checks": 2,
            "upstream_reply_checks": 2,
        },
        indent=2,
    )
)
