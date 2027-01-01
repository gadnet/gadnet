from __future__ import annotations

import fcntl
import json
import os
import re
import stat
import subprocess
from pathlib import Path

IFNAME = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")


def run(*args: str) -> str:
    executable = next(
        (
            f"{directory}/{args[0]}"
            for directory in ("/usr/sbin", "/sbin", "/usr/bin", "/bin")
            if os.access(f"{directory}/{args[0]}", os.X_OK)
        ),
        None,
    )
    if executable is None or args[0] not in ("ip", "tc", "modprobe", "insmod"):
        raise OSError("required ip/tc executable is unavailable")
    return subprocess.run(
        [executable, *args[1:]], text=True, capture_output=True, check=True, timeout=10
    ).stdout


def ensure_vlan_action() -> None:
    if Path("/sys/module/act_vlan").exists():
        return
    try:
        run("modprobe", "act_vlan")
        return
    except subprocess.CalledProcessError:
        pass
    module = (
        Path("/opt/gadnet/scripts/lib/kernel-modules")
        / os.uname().release
        / "act_vlan.ko"
    )
    if module.resolve(strict=True) != module:
        raise ValueError("unsafe VLAN module symlink")
    for path in (module, *module.parents):
        info = path.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("unsafe VLAN module ownership")
    if not stat.S_ISREG(module.stat().st_mode):
        raise ValueError("invalid VLAN module file")
    if not Path("/sys/module/act_vlan").exists():
        run("insmod", str(module))


def specifications():
    for handle, protocol in ((0x4701, "802.1Q"), (0x4702, "802.1ad")):
        yield (
            1,
            handle,
            {"vlan_id": 0, "vlan_ethtype": protocol},
            ["vlan_ethtype", protocol],
            ["action", "drop"],
        )
    for pcp in range(8):
        yield (
            2,
            0x4710 + pcp,
            {"vlan_id": 0, "vlan_prio": pcp},
            ["vlan_prio", str(pcp)],
            [
                "action",
                "skbedit",
                "priority",
                str(pcp),
                "pipe",
                "action",
                "vlan",
                "pop",
            ],
        )


def matches(rule: dict, keys: dict) -> bool:
    options = rule.get("options", {})
    if (
        rule.get("kind") != "flower"
        or options.get("keys") != keys
        or not options.get("skip_hw")
    ):
        return False
    actions = options.get("actions", [])
    if "vlan_ethtype" in keys:
        return (
            len(actions) == 1
            and actions[0].get("control_action", {}).get("type") == "drop"
        )
    pcp = keys["vlan_prio"]
    priorities = (
        ("none", ":0", "0:0", 0) if pcp == 0 else (f":{pcp:x}", f"0:{pcp:x}", pcp)
    )
    return (
        len(actions) == 2
        and actions[0].get("kind") == "skbedit"
        and actions[0].get("priority") in priorities
        and actions[0].get("control_action", {}).get("type") == "pipe"
        and actions[1].get("kind") == "vlan"
        and actions[1].get("vlan_action") == "pop"
        and actions[1].get("control_action", {}).get("type") == "pipe"
    )


def redirect_target(rule: dict) -> str:
    actions = rule.get("options", {}).get("actions", [])
    if not (
        rule.get("kind") == "matchall"
        and rule.get("protocol") == "all"
        and len(actions) == 1
        and actions[0].get("kind") == "mirred"
        and actions[0].get("mirred_action") == "redirect"
        and actions[0].get("direction") == "egress"
        and actions[0].get("control_action", {}).get("type") == "stolen"
    ):
        raise ValueError("unrecognized ingress redirect")
    target = actions[0].get("to_dev", "")
    if not IFNAME.fullmatch(target) or not target.startswith("ifb-"):
        raise ValueError("unrecognized IFB target")
    return target


def migrate_redirect(name: str, rules: list[dict]) -> None:
    legacy = [r for r in rules if r.get("pref") == 1 and r.get("options")]
    if not legacy:
        return
    if all(r.get("kind") == "flower" for r in legacy):
        return
    if len(legacy) != 1:
        raise ValueError("ambiguous legacy ingress filters")
    rule = legacy[0]
    target = redirect_target(rule)
    handle = rule["options"].get("handle")
    if not isinstance(handle, int) or handle < 1:
        raise ValueError("invalid legacy redirect handle")
    destination = [r for r in rules if r.get("pref") == 100 and r.get("options")]
    if destination:
        if len(destination) != 1:
            raise ValueError("ambiguous reserved QoS priority")
        redirect_target(destination[0])
    else:
        run(
            "tc",
            "filter",
            "add",
            "dev",
            name,
            "parent",
            "ffff:",
            "protocol",
            "all",
            "pref",
            "100",
            "matchall",
            "action",
            "mirred",
            "egress",
            "redirect",
            "dev",
            target,
        )
    run(
        "tc",
        "filter",
        "del",
        "dev",
        name,
        "parent",
        "ffff:",
        "protocol",
        "all",
        "pref",
        "1",
        "handle",
        hex(handle),
        "matchall",
    )


def reconcile() -> dict:
    ensure_vlan_action()
    links = json.loads(run("ip", "-j", "-d", "link", "show"))
    bridges = {
        link["ifname"]
        for link in links
        if link.get("linkinfo", {}).get("info_kind") == "bridge"
    }
    ports = sorted(link["ifname"] for link in links if link.get("master") in bridges)
    updated = 0
    failures = []
    for name in ports:
        if not IFNAME.fullmatch(name):
            failures.append({"port": name, "error": "invalid interface name"})
            continue
        try:
            qdiscs = json.loads(run("tc", "-j", "qdisc", "show", "dev", name))
            if not any(q.get("kind") in ("ingress", "clsact") for q in qdiscs):
                run("tc", "qdisc", "add", "dev", name, "ingress")
            rules = json.loads(
                run("tc", "-j", "filter", "show", "dev", name, "parent", "ffff:")
            )
            migrate_redirect(name, rules)
            current = {
                (r.get("pref"), r.get("options", {}).get("handle")): r for r in rules
            }
            for pref, handle, keys, selectors, actions in specifications():
                if matches(current.get((pref, handle), {}), keys):
                    continue
                run(
                    "tc",
                    "filter",
                    "replace",
                    "dev",
                    name,
                    "parent",
                    "ffff:",
                    "pref",
                    str(pref),
                    "protocol",
                    "802.1Q",
                    "handle",
                    hex(handle),
                    "flower",
                    "skip_hw",
                    "vlan_id",
                    "0",
                    *selectors,
                    *actions,
                )
                updated += 1
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            detail = (
                exc.stderr
                if isinstance(exc, subprocess.CalledProcessError)
                else str(exc)
            )
            failures.append({"port": name, "error": detail.strip()[:300]})
    return {"ports": len(ports), "updated": updated, "failures": failures}


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit("priority-tags requires root")
    fd = os.open(
        "/run/gadnet-priority-tags.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise SystemExit("unsafe priority-tags lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        result = reconcile()
        print(json.dumps(result), flush=True)
        if result["failures"]:
            raise SystemExit(1)
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()
