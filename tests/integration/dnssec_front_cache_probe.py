import argparse
import json
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def query(port, name, cd=False, tcp=False, host="127.0.0.1"):
    result = subprocess.run(
        [
            "dig",
            f"@{host}",
            "-p",
            str(port),
            name,
            "A",
            "+dnssec",
            "+cdflag" if cd else "+nocdflag",
            "+tcp" if tcp else "+notcp",
            "+time=3",
            "+tries=1",
            "+noall",
            "+comments",
            "+answer",
        ],
        capture_output=True,
        text=True,
        timeout=8,
        check=True,
    )
    return result.stdout


def probe(port, host="127.0.0.1"):
    results = []
    for tcp in (False, True):
        for name, cd, status in (
            ("cloudflare.com", False, "NOERROR"),
            ("dnssec-failed.org", False, "SERVFAIL"),
            ("dnssec-failed.org", True, "NOERROR"),
            ("dnssec-failed.org", False, "SERVFAIL"),
            ("gadnet.lan", False, "NOERROR"),
        ):
            output = query(port, name, cd, tcp, host)
            passed = f"status: {status}," in output
            flag_line = next(
                (line for line in output.splitlines() if "flags:" in line),
                "flags: ;",
            )
            flags = flag_line.split("flags:", 1)[1].split(";", 1)[0].split()
            if name == "cloudflare.com":
                passed = passed and "ad" in flags
            if cd:
                passed = passed and "cd" in flags and "ad" not in flags
            results.append(
                {"name": name, "cd": cd, "tcp": tcp, "passed": passed, "output": output}
            )
    print(json.dumps(results, indent=2), flush=True)
    if not all(row["passed"] for row in results):
        raise AssertionError("DNSSEC/CD cache isolation failed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--without-validator", action="store_true")
    parser.add_argument("--existing-port", type=int)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    if args.existing_port is not None:
        probe(args.existing_port, args.host)
        return
    with tempfile.TemporaryDirectory(prefix="gadnet-dnssec-probe-") as work:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config = Path(work) / "unbound.conf"
        validation = (
            '    module-config: "respip iterator"\n'
            if args.without_validator
            else '    module-config: "respip validator iterator"\n'
            '    trust-anchor-file: "/var/lib/unbound/root.key"\n'
            "    val-permissive-mode: no\n"
        )
        config.write_text(
            "server:\n    interface: 127.0.0.1\n"
            f'    port: {port}\n    username: ""\n    chroot: ""\n'
            f'    directory: "{work}"\n    pidfile: "{work}/unbound.pid"\n'
            "    use-syslog: no\n    do-not-query-localhost: no\n"
            "    access-control: 127.0.0.0/8 allow\n"
            '    domain-insecure: "gadnet.lan"\n'
            + validation
            + 'forward-zone:\n    name: "."\n'
            "    forward-addr: 127.0.0.1@53\n"
        )
        subprocess.run(["unbound-checkconf", str(config)], check=True, timeout=10)
        with (Path(work) / "unbound.log").open("w+") as log:
            process = subprocess.Popen(
                ["unbound", "-d", "-c", str(config)], stdout=log, stderr=log
            )
            try:
                for _ in range(50):
                    if process.poll() is not None:
                        raise RuntimeError("Temporary Unbound exited")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise TimeoutError("Temporary Unbound did not start")
                probe(port)
            finally:
                process.terminate()
                process.wait(timeout=5)


if __name__ == "__main__":
    main()
