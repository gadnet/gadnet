#!/usr/bin/env python3

import asyncio
import fcntl
import importlib.machinery
import importlib.util
import json
import os
import stat
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

STATE = Path("/etc/gadnet/wireguard")
MAINTENANCE_STATUS = Path("/run/gadnet-wireguard-maintain/status")
MAINTENANCE_OUTCOMES = {"unconfigured", "idle", "pending", "rolled_back", "failed"}


def publish_maintenance_status(outcome):
    if outcome not in MAINTENANCE_OUTCOMES:
        raise ValueError("Unexpected server maintenance outcome")
    directory = MAINTENANCE_STATUS.parent
    try:
        directory.mkdir(mode=0o755, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise OSError("Untrusted WireGuard maintenance status directory")
        if stat.S_IMODE(info.st_mode) != 0o755:
            directory.chmod(0o755)
        fd, path = tempfile.mkstemp(prefix=".status.", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as output:
                output.write(f"1 {int(time.time())} {outcome}\n")
                os.fchmod(output.fileno(), 0o644)
            os.replace(path, MAINTENANCE_STATUS)
        finally:
            Path(path).unlink(missing_ok=True)
    except OSError:
        print("WireGuard maintenance status could not be recorded", file=sys.stderr)


def load_api():
    spec = importlib.machinery.PathFinder.find_spec("api", ["/opt/gadnet"])
    if spec is None or spec.loader is None:
        raise RuntimeError("The WireGuard application package is missing")
    module = importlib.util.module_from_spec(spec)
    sys.modules["api"] = module
    spec.loader.exec_module(module)


async def root_nft_runner(operation, args, stdin):
    from api.network.netfilter.nft import root_wrapper_runner

    return await root_wrapper_runner(operation, args, stdin)


def inactive_reconcile(operation):
    if operation not in ("reconcile_state", "server_reconcile_state"):
        return False
    try:
        directory = STATE.lstat()
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0:
            raise RuntimeError("Unsafe WireGuard state directory")
        descriptor = os.open(STATE / ".lock", os.O_RDWR | os.O_NOFOLLOW)
    except FileNotFoundError:
        return False
    with os.fdopen(descriptor, "r+") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
            raise RuntimeError("Unsafe WireGuard lock")
        fcntl.flock(lock, fcntl.LOCK_EX)
        server = operation == "server_reconcile_state"
        if server and (STATE / "server-pending.json").exists():
            return False
        policy = STATE / ("server.json" if server else "policy.json")
        try:
            info = policy.lstat()
        except FileNotFoundError:
            print('{"inactive":true}')
            return True
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
            raise RuntimeError("Unsafe WireGuard policy")
        data = json.loads(policy.read_text())
        if server:
            if (
                isinstance(data, dict)
                and isinstance(data.get("settings"), dict)
                and data["settings"].get("enabled") is False
            ):
                print('{"inactive":true}')
                return True
            return False
        if (
            isinstance(data, dict)
            and isinstance(data.get("config"), dict)
            and data["config"].get("enabled") is False
        ):
            print('{"inactive":true}')
            return True
    return False


@contextmanager
def locked_state():
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = STATE.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0:
        raise RuntimeError("Unsafe WireGuard state directory")
    if stat.S_IMODE(directory.st_mode) != 0o700:
        STATE.chmod(0o700)
    descriptor = os.open(STATE / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
            raise RuntimeError("Unsafe WireGuard lock")
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def main():
    if os.geteuid() != 0:
        raise RuntimeError("Root required")
    scheduled_maintenance = sys.argv[1:] == ["--server-maintain"]
    if sys.argv[1:] == ["--boot"]:
        operation, payload = "boot", {}
    elif sys.argv[1:] == ["--server-boot"]:
        operation, payload = "server_boot", {}
    elif len(sys.argv) == 3 and sys.argv[1] == "--server-watch":
        if len(sys.argv[2]) != 32 or any(
            c not in "0123456789abcdef" for c in sys.argv[2]
        ):
            raise ValueError("Invalid change identifier")
        try:
            pending = json.loads((STATE / "server-pending.json").read_text())
        except FileNotFoundError:
            return
        if pending.get("nonce") != sys.argv[2]:
            return
        time.sleep(max(0, pending["deadline"] - time.time()) + 1)
        operation, payload = "server_maintain", {}
    elif scheduled_maintenance:
        if (
            not (STATE / "server.json").exists()
            and not (STATE / "server-pending.json").exists()
        ):
            publish_maintenance_status("unconfigured")
            return
        operation, payload = "server_maintain", {}
    elif len(sys.argv) == 1:
        raw = sys.stdin.buffer.read(131073)
        if len(raw) > 131072:
            raise ValueError("Request too large")
        request = json.loads(raw)
        operation, payload = request["operation"], request.get("payload", {})
    else:
        raise ValueError("No arguments accepted")
    if operation == "server_read_plan":
        load_api()
        from api.network.remote_access.server_state import read_plan

        with locked_state():
            print(json.dumps(read_plan(STATE)))
        return
    if inactive_reconcile(operation):
        return
    load_api()
    from api.infrastructure.system.privileged import _is_dev_host
    from api.network.netfilter import nft
    from api.network.wireguard.kernel import execute

    if _is_dev_host():
        raise RuntimeError("WireGuard must not run with development firewall writes")
    nft.set_runner(root_nft_runner)
    with locked_state():
        if operation.startswith("server_"):
            from api.network.remote_access.kernel import execute as server_execute

            answer = asyncio.run(
                server_execute(
                    (
                        "server_get"
                        if operation == "server_reconcile_state"
                        else operation
                    ),
                    payload,
                )
            )
        else:
            answer = asyncio.run(
                execute("get" if operation == "reconcile_state" else operation, payload)
            )
        if scheduled_maintenance:
            publish_maintenance_status(answer["outcome"])
        print(json.dumps(answer))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        if sys.argv[1:] == ["--server-maintain"] and os.geteuid() == 0:
            publish_maintenance_status("failed")
        print(
            "WireGuard operation failed; protection was not released", file=sys.stderr
        )
        sys.exit(1)
