from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import Awaitable, Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from api.infrastructure.logging.logger_factory import get_module_logger

from . import names
from .expr import ident

logger = get_module_logger(__name__)

Runner = Callable[[str, list[str], bytes | None], Awaitable[bytes]]

_APPLY_TIMEOUT = 30.0
_LIST_TIMEOUT = 15.0


class NftError(RuntimeError):
    pass


async def _wrapper_runner(op: str, args: list[str], stdin: bytes | None) -> bytes:
    from api.infrastructure.system.privileged import (
        PrivilegedOperationError,
        _is_dev_host,
        _run_async,
    )

    if _is_dev_host():
        if op == "nft_apply" and stdin:
            logger.debug("nft (dev host, not applied):\n%s", stdin.decode())
        if op == "nft_apply" or (args and args[0] == "--text"):
            return b""
        return b'{"nftables": []}'
    timeout = _APPLY_TIMEOUT if op == "nft_apply" else _LIST_TIMEOUT
    try:
        return await _run_async(op, args, stdin, timeout)
    except PrivilegedOperationError as exc:
        raise NftError(exc.stderr.strip() or str(exc)) from exc


async def root_wrapper_runner(op: str, args: list[str], stdin: bytes | None) -> bytes:
    if op not in ("nft_apply", "nft_list"):
        raise ValueError("Unknown firewall operation")
    process = await asyncio.create_subprocess_exec(
        "/bin/sh",
        "/opt/gadnet/scripts/security/gadnet-priv.sh",
        op,
        *args,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        output, _ = await asyncio.wait_for(process.communicate(stdin), timeout=30)
    except BaseException:
        if process.returncode is None:
            process.kill()
            await process.wait()
        raise
    if process.returncode:
        raise RuntimeError("Root firewall operation failed")
    return output


_runner: Runner = _wrapper_runner

_write_generation = 0


def write_generation() -> int:
    return _write_generation


def set_runner(runner: Runner | None) -> None:
    global _runner, _write_generation
    _runner = runner or _wrapper_runner
    _write_generation += 1


@dataclass
class Captured:

    scripts: list[str] = field(default_factory=list)
    lists: list[list[str]] = field(default_factory=list)
    listings: dict[str, Any] = field(default_factory=dict)

    @property
    def text(self) -> str:
        return "\n".join(self.scripts)


@contextlib.contextmanager
def capture(listings: dict[str, Any] | None = None) -> Iterator[Captured]:
    rec = Captured(listings=dict(listings or {}))

    async def _rec(op: str, args: list[str], stdin: bytes | None) -> bytes:
        if op == "nft_apply":
            rec.scripts.append((stdin or b"").decode())
            return b""
        rec.lists.append(list(args))
        key = " ".join(args)
        if key not in rec.listings and args and args[0] in ("--terse", "--text"):
            key = " ".join(args[1:])
        answer = rec.listings.get(key, {"nftables": []})
        if isinstance(answer, str):
            return answer.encode()
        return json.dumps(answer).encode()

    previous = _runner
    set_runner(_rec)
    try:
        yield rec
    finally:
        set_runner(previous)


def _target(chain_or_set: str, family: str, table: str) -> str:
    if (family, table) not in names.OWNED_TABLES:
        raise ValueError(f"table {family} {table} is not owned by GADNET")
    return f"{family} {table} {ident(chain_or_set)}"


class NftScript:

    def __init__(self) -> None:
        self._lines: list[str] = []

    def __bool__(self) -> bool:
        return bool(self._lines)

    def raw(self, line: str) -> NftScript:
        self._lines.append(line.strip())
        return self

    def add_chain(
        self, chain: str, *, family: str = names.FAMILY, table: str = names.TABLE
    ) -> NftScript:
        if chain in names.BASE_CHAINS:
            raise ValueError(f"base chain {chain} belongs to the skeleton")
        self._lines.append(f"add chain {_target(chain, family, table)}")
        return self

    def flush_chain(
        self, chain: str, *, family: str = names.FAMILY, table: str = names.TABLE
    ) -> NftScript:
        if chain in names.BASE_CHAINS:
            raise ValueError(f"base chain {chain} belongs to the skeleton")
        self._lines.append(f"flush chain {_target(chain, family, table)}")
        return self

    def delete_chain(
        self, chain: str, *, family: str = names.FAMILY, table: str = names.TABLE
    ) -> NftScript:
        if chain in names.BASE_CHAINS:
            raise ValueError(f"base chain {chain} belongs to the skeleton")
        self._lines.append(f"delete chain {_target(chain, family, table)}")
        return self

    def destroy_chain(
        self, chain: str, *, family: str = names.FAMILY, table: str = names.TABLE
    ) -> NftScript:
        if chain in names.BASE_CHAINS:
            raise ValueError(f"base chain {chain} belongs to the skeleton")
        self._lines.append(f"destroy chain {_target(chain, family, table)}")
        return self

    def add_rule(
        self,
        chain: str,
        rule: str,
        *,
        family: str = names.FAMILY,
        table: str = names.TABLE,
    ) -> NftScript:
        body = rule.strip()
        if not body or "\n" in body or ";" in body:
            raise ValueError(f"rule must be one statement without ';': {rule!r}")
        self._lines.append(f"add rule {_target(chain, family, table)} {body}")
        return self

    def delete_rule(
        self,
        chain: str,
        handle: int,
        *,
        family: str = names.FAMILY,
        table: str = names.TABLE,
    ) -> NftScript:
        self._lines.append(
            f"delete rule {_target(chain, family, table)} handle {int(handle)}"
        )
        return self

    def add_set(
        self,
        name: str,
        type_: str,
        *,
        flags: Iterable[str] = (),
        timeout: int | None = None,
        family: str = names.FAMILY,
        table: str = names.TABLE,
    ) -> NftScript:
        if not all(t.isidentifier() for t in type_.replace(" . ", " ").split()):
            raise ValueError(f"invalid set type {type_!r}")
        parts = [f"type {type_}"]
        flag_list = [f for f in flags if f]
        for f in flag_list:
            if f not in ("interval", "timeout", "constant", "dynamic"):
                raise ValueError(f"invalid set flag {f!r}")
        if flag_list:
            parts.append("flags " + ", ".join(flag_list))
        if flag_list and "interval" in flag_list:
            parts.append("auto-merge")
        if timeout is not None:
            parts.append(f"timeout {int(timeout)}s")
        self._lines.append(
            f"add set {_target(name, family, table)} {{ " + "; ".join(parts) + "; }"
        )
        return self

    def flush_set(
        self, name: str, *, family: str = names.FAMILY, table: str = names.TABLE
    ) -> NftScript:
        self._lines.append(f"flush set {_target(name, family, table)}")
        return self

    def delete_set(
        self, name: str, *, family: str = names.FAMILY, table: str = names.TABLE
    ) -> NftScript:
        self._lines.append(f"delete set {_target(name, family, table)}")
        return self

    def destroy_set(
        self, name: str, *, family: str = names.FAMILY, table: str = names.TABLE
    ) -> NftScript:
        self._lines.append(f"destroy set {_target(name, family, table)}")
        return self

    def add_elements(
        self,
        name: str,
        elements: Iterable[str],
        *,
        timeout: int | None = None,
        family: str = names.FAMILY,
        table: str = names.TABLE,
        chunk: int = 512,
    ) -> NftScript:
        suffix = f" timeout {int(timeout)}s" if timeout is not None else ""
        items = [f"{e}{suffix}" for e in dict.fromkeys(elements)]
        for i in range(0, len(items), chunk):
            self._lines.append(
                f"add element {_target(name, family, table)} "
                "{ " + ", ".join(items[i : i + chunk]) + " }"
            )
        return self

    def destroy_elements(
        self,
        name: str,
        elements: Iterable[str],
        *,
        family: str = names.FAMILY,
        table: str = names.TABLE,
        chunk: int = 512,
    ) -> NftScript:
        items = list(dict.fromkeys(elements))
        for i in range(0, len(items), chunk):
            self._lines.append(
                f"destroy element {_target(name, family, table)} "
                "{ " + ", ".join(items[i : i + chunk]) + " }"
            )
        return self

    def render(self) -> str:
        return "\n".join(self._lines) + ("\n" if self._lines else "")


async def apply(script: NftScript | str) -> None:
    global _write_generation
    text = script.render() if isinstance(script, NftScript) else script
    if not text.strip():
        return
    _write_generation += 1
    try:
        await _runner("nft_apply", [], text.encode())
    finally:
        _write_generation += 1


async def replace_chain(
    chain: str,
    rules: Iterable[str],
    *,
    family: str = names.FAMILY,
    table: str = names.TABLE,
    before: NftScript | None = None,
) -> None:
    s = NftScript()
    if before:
        for line in before.render().splitlines():
            s.raw(line)
    s.add_chain(chain, family=family, table=table)
    s.flush_chain(chain, family=family, table=table)
    for rule in rules:
        s.add_rule(chain, rule, family=family, table=table)
    await apply(s)


async def flush_chain(
    chain: str, *, family: str = names.FAMILY, table: str = names.TABLE
) -> None:
    await apply(
        NftScript()
        .add_chain(chain, family=family, table=table)
        .flush_chain(chain, family=family, table=table)
    )


async def replace_set(
    name: str,
    type_: str,
    elements: Iterable[str],
    *,
    flags: Iterable[str] = (),
    timeout: int | None = None,
    family: str = names.FAMILY,
    table: str = names.TABLE,
) -> None:
    s = NftScript().add_set(
        name, type_, flags=flags, timeout=timeout, family=family, table=table
    )
    s.flush_set(name, family=family, table=table)
    s.add_elements(name, elements, family=family, table=table)
    await apply(s)


async def add_elements(
    name: str,
    elements: Iterable[str],
    *,
    timeout: int | None = None,
    family: str = names.FAMILY,
    table: str = names.TABLE,
) -> None:
    await apply(
        NftScript().add_elements(
            name, elements, timeout=timeout, family=family, table=table
        )
    )


async def destroy_elements(
    name: str,
    elements: Iterable[str],
    *,
    family: str = names.FAMILY,
    table: str = names.TABLE,
) -> None:
    await apply(
        NftScript().destroy_elements(name, elements, family=family, table=table)
    )


@dataclass(frozen=True)
class NftRule:

    family: str
    table: str
    chain: str
    handle: int
    comment: str
    packets: int
    bytes: int
    expr: list[Any]

    @property
    def verdict(self) -> str:
        for e in reversed(self.expr):
            if not isinstance(e, dict):
                continue
            for key in ("accept", "drop", "return", "continue", "queue"):
                if key in e:
                    return key
            if "jump" in e:
                return f"jump {e['jump'].get('target', '')}"
            if "goto" in e:
                return f"goto {e['goto'].get('target', '')}"
            if "reject" in e:
                return "reject"
            for key in ("dnat", "snat", "masquerade", "redirect", "log"):
                if key in e:
                    return key
        return ""


@dataclass(frozen=True)
class NftSetInfo:
    name: str
    type: str
    elements: list[Any]


async def _list(args: list[str]) -> dict[str, Any]:
    out = await _runner("nft_list", args, None)
    if not out.strip():
        return {"nftables": []}
    try:
        data = json.loads(out.decode(errors="replace"))
    except json.JSONDecodeError as exc:
        raise NftError(f"nft -j list {' '.join(args)}: unparseable output") from exc
    return data if isinstance(data, dict) else {"nftables": []}


def rules_from(data: dict[str, Any]) -> list[NftRule]:
    rules: list[NftRule] = []
    for item in data.get("nftables", []):
        rule = item.get("rule") if isinstance(item, dict) else None
        if not rule:
            continue
        packets = byts = 0
        for e in rule.get("expr", []):
            if isinstance(e, dict) and isinstance(e.get("counter"), dict):
                packets += int(e["counter"].get("packets", 0))
                byts += int(e["counter"].get("bytes", 0))
        rules.append(
            NftRule(
                family=rule.get("family", ""),
                table=rule.get("table", ""),
                chain=rule.get("chain", ""),
                handle=int(rule.get("handle", 0)),
                comment=str(rule.get("comment", "")),
                packets=packets,
                bytes=byts,
                expr=list(rule.get("expr", [])),
            )
        )
    return rules


async def list_chain(
    chain: str, *, family: str = names.FAMILY, table: str = names.TABLE
) -> list[NftRule]:
    try:
        data = await _list(["chain", family, table, ident(chain)])
    except NftError as exc:
        if "No such file or directory" in str(exc) or "does not exist" in str(exc):
            return []
        raise
    return rules_from(data)


async def list_table(
    *, family: str = names.FAMILY, table: str = names.TABLE, terse: bool = False
) -> dict[str, Any]:
    args = ["table", family, table]
    return await _list(["--terse", *args] if terse else args)


async def table_rules(
    *, family: str = names.FAMILY, table: str = names.TABLE
) -> list[NftRule]:
    return rules_from(await list_table(family=family, table=table, terse=True))


async def chain_exists(
    chain: str, *, family: str = names.FAMILY, table: str = names.TABLE
) -> bool:
    data = await list_table(family=family, table=table, terse=True)
    return any(
        isinstance(i, dict) and i.get("chain", {}).get("name") == chain
        for i in data.get("nftables", [])
    )


async def list_chains(
    *, family: str = names.FAMILY, table: str = names.TABLE
) -> list[str]:
    data = await list_table(family=family, table=table, terse=True)
    return [
        i["chain"]["name"]
        for i in data.get("nftables", [])
        if isinstance(i, dict) and "chain" in i
    ]


async def list_set(
    name: str, *, family: str = names.FAMILY, table: str = names.TABLE
) -> NftSetInfo | None:
    try:
        data = await _list(["set", family, table, ident(name)])
    except NftError as exc:
        if "No such file or directory" in str(exc) or "does not exist" in str(exc):
            return None
        raise
    for item in data.get("nftables", []):
        s = item.get("set") if isinstance(item, dict) else None
        if s:
            return NftSetInfo(
                name=s.get("name", name),
                type=str(s.get("type", "")),
                elements=list(s.get("elem", [])),
            )
    return None


def element_values(info: NftSetInfo | None) -> list[str]:
    if info is None:
        return []
    out: list[str] = []
    for e in info.elements:
        if isinstance(e, dict) and "elem" in e:
            e = e["elem"].get("val", e["elem"])
        if isinstance(e, dict) and "prefix" in e:
            out.append(f"{e['prefix']['addr']}/{e['prefix']['len']}")
        elif isinstance(e, dict) and "range" in e:
            out.append(f"{e['range'][0]}-{e['range'][1]}")
        else:
            out.append(str(e))
    return out


async def list_ruleset_text() -> str:
    out = await _runner("nft_list", ["--text", "ruleset"], None)
    return out.decode(errors="replace")


async def list_text(
    obj: str,
    *,
    family: str = names.FAMILY,
    table: str = names.TABLE,
    name: str | None = None,
) -> str:
    if obj not in ("table", "chain", "set", "map"):
        raise ValueError(f"cannot list {obj!r}")
    if (family, table) not in names.OWNED_TABLES:
        raise ValueError(f"table {family} {table} is not owned by GADNET")
    args = ["--text", obj, family, table]
    if obj != "table":
        if name is None:
            raise ValueError(f"{obj} needs a name")
        args.append(ident(name))
    out = await _runner("nft_list", args, None)
    return out.decode(errors="replace")


__all__ = [
    "Captured",
    "NftError",
    "NftRule",
    "NftScript",
    "NftSetInfo",
    "add_elements",
    "apply",
    "capture",
    "chain_exists",
    "destroy_elements",
    "element_values",
    "flush_chain",
    "list_chain",
    "list_chains",
    "list_ruleset_text",
    "list_text",
    "rules_from",
    "list_set",
    "list_table",
    "replace_chain",
    "replace_set",
    "set_runner",
    "table_rules",
]
