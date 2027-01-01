from __future__ import annotations

import ast
import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

from api.network.dns_filter.unbound_utils import (
    CHECKCONF_TIMEOUT_SECONDS,
    checkconf_command,
)

SOURCE = (
    Path(__file__).resolve().parents[3]
    / "router/api/network/dns_filter/unbound_config_generator.py"
)


def checker(needed=True, response=(0, b"", b"")):
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    cls = next(
        n
        for n in tree.body
        if isinstance(n, ast.ClassDef) and n.name == "UnboundConfigGenerator"
    )
    method = next(
        n
        for n in cls.body
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "check_config"
    )
    run = AsyncMock(return_value=response)
    fingerprint = AsyncMock(return_value=needed)
    namespace = {
        "run_command_with_timeout": run,
        "checkconf_command": checkconf_command,
        "CHECKCONF_TIMEOUT_SECONDS": CHECKCONF_TIMEOUT_SECONDS,
        "_reload_needed": fingerprint,
        "_validation_snapshot": AsyncMock(return_value=None),
        "_remember_validation": AsyncMock(),
        "get_module_logger": Mock(return_value=Mock()),
        "__name__": __name__,
    }
    exec(  # noqa: S102
        compile(ast.Module(body=[method], type_ignores=[]), str(SOURCE), "exec"),
        namespace,
    )
    return namespace["check_config"], run, fingerprint


def test_unchanged_applies_do_not_spawn_checkconf():
    check, run, fingerprint = checker(needed=False)
    ok, _ = asyncio.run(check(None, only_if_changed=True))
    assert ok
    fingerprint.assert_awaited_once()
    run.assert_not_awaited()


@pytest.mark.parametrize("only_if_changed", [False, True])
def test_modified_configuration_is_still_validated(only_if_changed):
    check, run, _ = checker(needed=True)
    ok, _ = asyncio.run(check(None, only_if_changed=only_if_changed))
    assert ok
    run.assert_awaited_once_with(checkconf_command(), timeout=CHECKCONF_TIMEOUT_SECONDS)


def test_change_validation_rejects_timeout_with_an_explanation():
    check, run, _ = checker()
    run.side_effect = TimeoutError
    ok, detail = asyncio.run(check(None, only_if_changed=True))
    assert not ok
    assert f"timed out after {CHECKCONF_TIMEOUT_SECONDS:g} seconds" in detail


def test_explicit_check_does_not_skip_even_if_unchanged():
    check, run, fingerprint = checker(needed=False)
    assert asyncio.run(check(None))[0]
    run.assert_awaited_once()
    fingerprint.assert_not_awaited()


@pytest.mark.parametrize("response", [(1, b"", b"invalid config"), (1, b"", b"")])
def test_bad_modified_configuration_is_rejected(response):
    check, run, _ = checker(response=response)
    assert asyncio.run(check(None, only_if_changed=True))[0] is False
    run.assert_awaited_once()


def test_unknown_fingerprint_falls_back_to_validation():
    check, run, fingerprint = checker()
    fingerprint.side_effect = OSError("cannot inspect configuration")
    assert asyncio.run(check(None, only_if_changed=True))[0]
    run.assert_awaited_once()


def test_validator_failure_is_not_accepted():
    check, run, _ = checker()
    run.side_effect = OSError("cannot execute checkconf")
    assert asyncio.run(check(None, only_if_changed=True))[0] is False
