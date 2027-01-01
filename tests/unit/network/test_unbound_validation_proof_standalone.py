from __future__ import annotations

import ast
import asyncio
import time
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

from api.network.dns_filter.unbound_utils import (
    CHECKCONF_TIMEOUT_SECONDS,
    checkconf_command,
)

SOURCE = (
    Path(__file__).resolve().parents[3]
    / "router/api/network/dns_filter/unbound_utils.py"
)


def proof_state():
    names = {"validation_snapshot", "remember_validation", "_consume_validation"}
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    functions = [
        node
        for node in tree.body
        if isinstance(node, ast.AsyncFunctionDef) and node.name in names
    ]
    assert len(functions) == len(names)
    namespace = {
        "asyncio": asyncio,
        "time": time,
        "Path": Path,
        "__package__": "api.network.dns_filter",
        "_validation_proof": None,
        "_VALIDATION_PROOF_MAX_AGE_SECONDS": 30.0,
        "_config_fingerprint_sync": Mock(return_value="snapshot-A"),
        "_reload_watch_paths": lambda: ([Path("/etc/unbound/unbound.conf")], []),
    }
    exec(  # noqa: S102
        compile(ast.Module(body=functions, type_ignores=[]), str(SOURCE), "exec"),
        namespace,
    )
    return namespace


def test_successful_stable_validation_is_reused_exactly_once():
    state = proof_state()

    async def scenario():
        before = await state["validation_snapshot"]()
        await state["remember_validation"](before)
        assert await state["_consume_validation"]() is True
        assert await state["_consume_validation"]() is False

    asyncio.run(scenario())


@pytest.mark.parametrize("change_at", ["during", "after"])
def test_configuration_change_invalidates_proof(change_at):
    state = proof_state()

    async def scenario():
        before = await state["validation_snapshot"]()
        if change_at == "during":
            state["_config_fingerprint_sync"].return_value = "snapshot-B"
        await state["remember_validation"](before)
        state["_config_fingerprint_sync"].return_value = "snapshot-B"
        assert await state["_consume_validation"]() is False

    asyncio.run(scenario())


def test_expired_proof_is_not_reused():
    state = proof_state()
    state["_validation_proof"] = ("snapshot-A", time.monotonic() - 31)
    assert asyncio.run(state["_consume_validation"]()) is False


@pytest.mark.parametrize("failure", [None, OSError("unreadable")])
def test_unknown_snapshot_cannot_establish_proof(failure):
    state = proof_state()
    if failure is None:
        state["_config_fingerprint_sync"].return_value = None
    else:
        state["_config_fingerprint_sync"].side_effect = failure

    async def scenario():
        before = await state["validation_snapshot"]()
        assert before is None
        await state["remember_validation"](before)
        assert await state["_consume_validation"]() is False

    asyncio.run(scenario())


def test_custom_front_path_cannot_reuse_default_path_validation():
    state = proof_state()
    state["_reload_watch_paths"] = lambda: ([Path("/custom/unbound.conf")], [])
    assert asyncio.run(state["validation_snapshot"]()) is None


def test_starting_new_validation_clears_an_older_proof():
    state = proof_state()
    state["_validation_proof"] = ("snapshot-A", time.monotonic())
    asyncio.run(state["validation_snapshot"]())
    assert asyncio.run(state["_consume_validation"]()) is False


def test_failed_final_comparison_does_not_reuse_proof():
    state = proof_state()
    state["_validation_proof"] = ("snapshot-A", time.monotonic())
    state["_config_fingerprint_sync"].side_effect = OSError("unreadable")
    assert asyncio.run(state["_consume_validation"]()) is False


@pytest.mark.parametrize(
    "changed,rejected", [(False, False), (True, False), (True, True)]
)
def test_generator_to_reload_handoff_validates_unchanged_snapshot_once(
    tmp_path, changed, rejected
):
    state = proof_state()
    generator_source = SOURCE.with_name("unbound_config_generator.py")
    tree = ast.parse(generator_source.read_text(encoding="utf-8"))
    cls = next(
        n
        for n in tree.body
        if isinstance(n, ast.ClassDef) and n.name == "UnboundConfigGenerator"
    )
    check = next(
        n
        for n in cls.body
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "check_config"
    )
    utils_tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    methods = [
        n
        for n in utils_tree.body
        if isinstance(n, ast.AsyncFunctionDef)
        and n.name in {"validate_unbound_config", "_reload_unbound_now"}
    ]
    for name in ("unbound_control.pem", "unbound_control.key"):
        (tmp_path / name).write_bytes(b"synthetic-pki-file")

    def path(value):
        if value in {
            "/etc/unbound/unbound_control.pem",
            "/etc/unbound/unbound_control.key",
        }:
            return tmp_path / Path(value).name
        return Path(value)

    run = AsyncMock(return_value=(0, b"", b""))
    state.update(
        Path=path,
        _reload_needed=AsyncMock(return_value=True),
        _validation_snapshot=state["validation_snapshot"],
        _remember_validation=state["remember_validation"],
        run_command_with_timeout=run,
        checkconf_command=checkconf_command,
        CHECKCONF_TIMEOUT_SECONDS=CHECKCONF_TIMEOUT_SECONDS,
        get_module_logger=Mock(return_value=Mock()),
        __name__=__name__,
    )
    exec(  # noqa: S102
        compile(
            ast.Module(body=[check, *methods], type_ignores=[]), str(SOURCE), "exec"
        ),
        state,
    )

    async def scenario():
        assert (await state["check_config"](None))[0]
        if changed:
            state["_config_fingerprint_sync"].return_value = "snapshot-B"
        if rejected:
            run.return_value = (1, b"", b"invalid configuration")
        assert await state["_reload_unbound_now"]() is (not rejected)

    asyncio.run(scenario())
    commands = [call.args[0] for call in run.await_args_list]
    validations = [command for command in commands if "unbound-checkconf" in command]
    assert len(validations) == (2 if changed else 1)
    if rejected:
        assert not any("unbound-control" in command for command in commands)
    else:
        assert commands[-1][-2:] == ["unbound-control", "reload"]
