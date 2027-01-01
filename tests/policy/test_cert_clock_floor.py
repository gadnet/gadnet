from __future__ import annotations

import ast
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CERTS = REPO / "router/api" / "certificates"
CLOCK_FLOOR = REPO / "router/api" / "core" / "clock_floor.py"
SYSTEM_CONF = REPO / "config" / "system.conf"

BARE_NOW_WINDOW = re.compile(
    r"not_valid_before\s*=\s*datetime\.now\(UTC\)\s*\n\s*not_valid_after\s*="
)


def test_shared_clock_floor_helper_exists() -> None:
    assert CLOCK_FLOOR.is_file(), (
        "the floor logic must live in one place; before this change it existed "
        "only inside api/updates/keyset.py and the PKI never adopted it"
    )
    text = CLOCK_FLOOR.read_text(encoding="utf-8")
    for fn in ("clock_floor", "trustworthy_now", "certificate_validity_window"):
        assert f"def {fn}" in text, f"{fn} must be part of the shared helper"


def test_no_certificate_is_minted_from_a_bare_now() -> None:
    offenders = []
    for path in (REPO / "router/api").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if BARE_NOW_WINDOW.search(text):
            offenders.append(str(path.relative_to(REPO)))
    assert not offenders, (
        "validity windows must come from certificate_validity_window(), which "
        "backdates notBefore and floors notAfter at the image build time:\n  "
        + "\n  ".join(offenders)
    )


def test_admin_client_signer_uses_the_shared_window() -> None:
    signer = (
        REPO
        / "router/api"
        / "registration"
        / "certificate"
        / "_helpers"
        / "certificate_signer.py"
    )
    text = signer.read_text(encoding="utf-8")
    assert "certificate_validity_window(" in text
    assert "datetime.now(UTC)" not in text


def test_internal_ca_uses_the_shared_window() -> None:
    text = (CERTS / "internal_ca.py").read_text(encoding="utf-8")
    tree = ast.parse(text)
    mint_sites = 0
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        setters = [
            node
            for node in ast.walk(function)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in {"not_valid_before", "not_valid_after"}
        ]
        if not setters:
            continue
        windows = [
            node.targets[0].elts
            for node in ast.walk(function)
            if isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Name)
            and node.value.func.id == "certificate_validity_window"
            and isinstance(node.targets[0], ast.Tuple)
            and len(node.targets[0].elts) == 2
        ]
        for setter in setters:
            index = 0 if setter.func.attr == "not_valid_before" else 1
            allowed = {
                pair[index].id for pair in windows if isinstance(pair[index], ast.Name)
            }
            assert setter.args and isinstance(setter.args[0], ast.Name)
            assert (
                setter.args[0].id in allowed
            ), f"{function.name}: {setter.func.attr} must use the shared window"
        mint_sites += 1
    assert mint_sites, "no certificate validity setters were checked"


def test_openssl_cli_compensates_for_a_backdated_clock() -> None:
    text = (CERTS / "openssl_cli.py").read_text(encoding="utf-8")
    assert "_effective_validity_days" in text
    assert (
        "str(validity_days)" not in text
    ), "a raw -days value re-introduces the bug on the post-quantum chain"


def test_skew_allowance_is_operator_tunable() -> None:
    conf = SYSTEM_CONF.read_text(encoding="utf-8")
    assert re.search(
        r'^export CERT_CLOCK_SKEW_HOURS="\d+"', conf, re.MULTILINE
    ), "rule 50: the backdating window is an operator knob"


def test_build_timestamp_is_floored_at_the_actual_build() -> None:
    rpi = REPO / "image" / "build-lib" / "rpi-configuration.sh"
    text = rpi.read_text(encoding="utf-8")
    assert "_now_unix=$(date -u +%s)" in text
    assert 'BUILD_UNIX="$_now_unix"' in text


@pytest.mark.parametrize("behind_days", [0, 30, 200])
def test_window_keeps_the_full_lifetime_when_the_clock_is_behind(
    behind_days: int, tmp_path: Path
) -> None:
    source = CLOCK_FLOOR.read_text(encoding="utf-8")
    namespace: dict[str, object] = {"__name__": "clock_floor_under_test"}
    exec(compile(source, str(CLOCK_FLOOR), "exec"), namespace)  # noqa: S102

    anchor = tmp_path / "build-timestamp"
    anchor.write_text("BUILD_UNIX=0\n", encoding="utf-8")
    build_time = datetime.now(UTC) - timedelta(days=behind_days)
    os.utime(anchor, (build_time.timestamp(), build_time.timestamp()))

    window = namespace["certificate_validity_window"]
    validity_days = 100
    not_before, not_after = window(validity_days, now=build_time, anchor_path=anchor)

    assert not_before < build_time, "notBefore must be backdated for clock skew"
    lifetime = not_after - build_time
    assert lifetime >= timedelta(days=validity_days - 1), (
        f"a {validity_days}-day leaf minted {behind_days} days behind real time "
        f"kept only {lifetime.days} days"
    )
