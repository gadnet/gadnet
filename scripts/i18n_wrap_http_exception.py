#!/usr/bin/env python3

from __future__ import annotations

import re
import sys
from pathlib import Path

_DETAIL_LITERAL = re.compile(r"""detail=(?![_\(])(['"])([^'"\\]*(?:\\.[^'"\\]*)*)\1""")


FILES = [
    "api/admin/pwa.py",
    "api/admin/routes/dns_filter.py",
    "api/admin/routes/dns_categories.py",
    "api/admin/routes/dns_conditional.py",
    "api/admin/routes/dns_protocol.py",
    "api/admin/routes/devices.py",
    "api/admin/routes/users.py",
    "api/admin/routes/zones.py",
    "api/admin/routes/wifi.py",
    "api/admin/routes/webauthn.py",
    "api/admin/routes/switch.py",
    "api/admin/routes/recovery.py",
    "api/admin/routes/policies.py",
    "api/admin/routes/health.py",
    "api/admin/routes/geoip.py",
    "api/admin/routes/credentials.py",
    "api/admin/routes/config.py",
    "api/admin/routes/certificates.py",
    "api/admin/routes/tls_fingerprint.py",
    "api/admin/dashboards/security.py",
    "api/admin/dashboards/compliance.py",
    "api/admin/dashboards/anomaly.py",
    "api/auth/dependencies.py",
    "api/auth/emergency/endpoints.py",
    "api/auth/validators.py",
    "api/network/ui/network_map.py",
    "api/network/ui/access.py",
    "api/routes/scep.py",
    "api/routes/pki.py",
]


def ensure_import(text: str) -> tuple[str, bool]:
    if re.search(r"^\s*from\s+api\.i18n\s+import\b.*\b_\b", text, re.MULTILINE):
        return text, False
    lines = text.splitlines(keepends=True)
    last_import = -1
    for i, line in enumerate(lines[:120]):
        s = line.lstrip()
        if s.startswith(("import ", "from ")) and "noqa" not in s.lower():
            last_import = i
    if last_import < 0:
        return "from api.i18n import _\n\n" + text, True
    insert_at = last_import + 1
    lines.insert(insert_at, "from api.i18n import _\n")
    return "".join(lines), True


def wrap_literals(text: str) -> tuple[str, int]:
    count = 0

    def repl(m: re.Match[str]) -> str:
        nonlocal count
        count += 1
        quote = m.group(1)
        body = m.group(2)
        return f"detail=_({quote}{body}{quote})"

    return _DETAIL_LITERAL.sub(repl, text), count


def process(path: Path) -> tuple[int, bool]:
    text = path.read_text(encoding="utf-8")
    new_text, wrapped = wrap_literals(text)
    if wrapped == 0:
        return 0, False
    new_text, imported = ensure_import(new_text)
    path.write_text(new_text, encoding="utf-8", newline="\n")
    return wrapped, imported


def main() -> int:
    total_wrapped = 0
    total_files = 0
    source_root = Path(__file__).resolve().parents[1] / "router"
    for rel in FILES:
        p = source_root / rel
        if not p.exists():
            print(f"skip (missing): {rel}")
            continue
        n, imported = process(p)
        if n:
            total_wrapped += n
            total_files += 1
            tag = " +import" if imported else ""
            print(f"{rel}: wrapped {n}{tag}")
    print(f"--- total: {total_wrapped} literals across {total_files} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
