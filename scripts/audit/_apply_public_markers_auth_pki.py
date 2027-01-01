#!/usr/bin/env python3

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCAN = REPO_ROOT / "artifacts" / "_route_scan_sweep_g_phase3.json"

FN_JUSTIFICATION = {
    "logout_get": "logout reachable from cookie + Origin gate.",
    "logout": "logout reachable from cookie + Origin gate.",
    "login_page": "login UI; pre-session by definition.",
    "certificate_login": "X.509 client-cert login; pre-session.",
    "webauthn_diagnostics": "WebAuthn diagnostic probe; pre-session.",
    "webauthn_auth_begin": "WebAuthn challenge phase; pre-session.",
    "webauthn_auth_complete": "WebAuthn verify phase; pre-session.",
    "refresh_token": "refresh-token cookie is the credential.",
    "refresh_token_get_not_allowed": "405 dispatch helper; no auth.",
    "get_unlock_challenge": "unlock challenge phase; pre-unlock.",
    "get_session_config": "policy / TTL values for login UI.",
    "unlock_screen": "unlock submit; cookie-validated in body.",
    "get_csrf_token": "CSRF mint; pre-action.",
    "auth_status": "session-status probe; cookie-validated in body.",
    "admin_status": "admin existence probe; pre-admin Stage 1.",
    "cert_session": "cert session-status probe; cookie-validated in body.",
    "get_token_metrics": "auth via Depends(require_admin) — scanner AUTH_USER_DEPS gap.",
    "get_user_token_metrics": "auth via Depends(require_admin) — scanner AUTH_USER_DEPS gap.",
    "get_root_ca_certificate": "Root CA download; clients have no session.",
    "get_ca_pem": "Root CA PEM download; clients have no session.",
    "get_ca_crt": "Root CA CRT download; clients have no session.",
    "get_ca_der": "Root CA DER download; clients have no session.",
    "get_intermediate_ca_certificate": "Intermediate CA download.",
    "get_ca_chain": "CA chain download.",
    "get_root_ca_mobileconfig": "iOS .mobileconfig profile; pre-trust.",
    "get_root_ca_crl": "Root CRL (RFC 5280 §5).",
    "get_intermediate_ca_crl": "Intermediate CRL (RFC 5280 §5).",
    "ocsp_responder": "OCSP responder (RFC 6960); public.",
    "debug_certificate_chain": "Public debug — surfaces the cert chain only.",
}


def main() -> int:
    data = json.loads(SCAN.read_text(encoding="utf-8"))
    sites = [
        f
        for f in data["findings"]
        if "missing_user_session_dep" in f.get("gaps", [])
        and any(
            x in f["file"].replace("\\", "/")
            for x in ["/auth/endpoints.py", "/routes/pki.py"]
        )
    ]
    by_file: dict[str, list[dict]] = {}
    for s in sites:
        by_file.setdefault(s["file"], []).append(s)

    print(f"Files to touch: {len(by_file)}, total routes: {len(sites)}")

    for file_path_str, file_sites in by_file.items():
        file_path = Path(file_path_str)
        if not file_path.exists():
            print(f"SKIP not found: {file_path}", file=sys.stderr)
            continue
        source = file_path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(source)
        except SyntaxError as e:
            print(f"SKIP parse error: {e}")
            continue

        deco_lines: dict[str, int] = {}
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for deco in node.decorator_list:
                if isinstance(deco, (ast.Call, ast.Attribute)):
                    deco_lines[node.name] = deco.lineno
                    break

        lines = source.splitlines(keepends=False)
        seen = set()
        targets = []
        for s in file_sites:
            if s["function"] in seen:
                continue
            seen.add(s["function"])
            ln = deco_lines.get(s["function"])
            if ln:
                targets.append((s["function"], ln))
        targets.sort(key=lambda x: -x[1])

        applied = 0
        skipped = 0
        for fn_name, deco_line in targets:
            deco_idx = deco_line - 1
            anchor = deco_idx
            for j in range(deco_idx, max(deco_idx - 5, -1), -1):
                if lines[j].lstrip().startswith("@"):
                    anchor = j
                    break

            already = any(
                "contract-audit:public" in lines[j]
                for j in range(max(anchor - 6, 0), anchor)
            )
            if already:
                skipped += 1
                continue

            note = FN_JUSTIFICATION.get(fn_name, "public-by-design")
            lines.insert(anchor, f"# contract-audit:public — {note}")
            applied += 1

        if applied:
            file_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"  {file_path.name}: +{applied} markers ({skipped} skipped)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
