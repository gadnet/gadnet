from __future__ import annotations

import re
from pathlib import Path

TARGETS = [
    "api/admin/routes/dns_filter.py",
    "api/admin/routes/dns_protocol.py",
    "api/admin/routes/dns_conditional.py",
    "api/admin/routes/dns_categories.py",
    "api/admin/routes/credentials.py",
    "api/admin/routes/config.py",
    "api/admin/routes/certificates.py",
    "api/admin/routes/zones.py",
    "api/admin/routes/users.py",
    "api/admin/routes/wifi.py",
    "api/admin/routes/tls_fingerprint.py",
    "api/admin/routes/switch.py",
    "api/admin/routes/firewall_terminal.py",
    "api/admin/routes/topology.py",
    "api/admin/routes/vm_simulator.py",
    "api/admin/routes/gdpr.py",
    "api/admin/routes/geoip.py",
    "api/admin/dashboards/anomaly.py",
    "api/admin/dashboards/security.py",
    "api/admin/dashboards/wifi_security.py",
    "api/admin/dashboards/compliance.py",
]

IMPORT_LINE_ROUTES = "from ...auth.dependencies import verify_csrf_token_state_changing"
IMPORT_LINE_DASHBOARDS = (
    "from ....auth.dependencies import verify_csrf_token_state_changing"
)


def add_import(content: str, import_line: str) -> str:
    if "verify_csrf_token_state_changing" in content:
        return content
    pat = re.compile(r"^(from \.\.\.+auth[\w.]*\s+import[^\n]+\n)", re.MULTILINE)
    last = None
    for m in pat.finditer(content):
        last = m
    if last:
        end = last.end()
        return content[:end] + import_line + "\n" + content[end:]
    return content


def find_matching_paren(content: str, start: int) -> int | None:
    depth = 1
    i = start
    in_str = False
    str_char = None
    while i < len(content):
        c = content[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == str_char:
                in_str = False
                str_char = None
        elif c in ('"', "'"):
            in_str = True
            str_char = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def add_csrf_to_router(content: str) -> tuple[str, int]:
    pat = re.compile(r"^(\w+_router|router)\s*=\s*APIRouter\(", re.MULTILINE)
    changes = 0
    for m in list(pat.finditer(content))[::-1]:
        close_idx = find_matching_paren(content, m.end())
        if close_idx is None:
            continue
        block = content[m.end() : close_idx]
        if "verify_csrf_token_state_changing" in block:
            continue
        if "dependencies=" in block:
            new_block = re.sub(
                r"dependencies\s*=\s*\[",
                "dependencies=[Depends(verify_csrf_token_state_changing), ",
                block,
                count=1,
            )
        else:
            stripped = block.rstrip().rstrip(",")
            new_block = (
                stripped + ", dependencies=[Depends(verify_csrf_token_state_changing)]"
            )
        content = content[: m.end()] + new_block + content[close_idx:]
        changes += 1
    return content, changes


def main() -> None:
    total = 0
    for path in TARGETS:
        p = Path(path)
        if not p.exists():
            continue
        src = p.read_text(encoding="utf-8")
        original = src
        is_dashboard = "dashboards" in path
        src = add_import(
            src, IMPORT_LINE_DASHBOARDS if is_dashboard else IMPORT_LINE_ROUTES
        )
        src, n = add_csrf_to_router(src)
        if src != original:
            p.write_text(src, encoding="utf-8")
            total += n
            print(f"{path}: +{n} router(s) gated")
    print(f"TOTAL: {total} routers updated")


if __name__ == "__main__":
    main()
