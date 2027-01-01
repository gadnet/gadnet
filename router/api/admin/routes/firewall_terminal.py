#!/usr/bin/env python3

import re
import shlex
import time

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, field_validator

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import HTTPInternalError, HTTPRateLimitError
from ...i18n import _
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import redis_rate_limiter
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...infrastructure.validation.validators.command_validator import (
    SHELL_DANGEROUS_CHARS,
    CommandCategory,
    CommandValidator,
)

firewall_terminal_router = APIRouter(
    tags=["Firewall Terminal"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)
logger = get_module_logger(__name__)

_command_validator = CommandValidator()

TERMINAL_RATE_LIMIT_MAX = 60
TERMINAL_RATE_LIMIT_WINDOW_SECONDS = 60


class TerminalCommandRequest(BaseModel):

    command: str

    @field_validator("command")
    @classmethod
    def validate_command_length(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Command cannot be empty")
        if len(v) > 500:
            raise ValueError("Command too long (max 500 characters)")
        return v.strip()


class TerminalCommandResponse(BaseModel):

    success: bool
    output: str = ""
    error: str = ""


TERMINAL_ALLOWED_COMMANDS = {
    "nft": {
        "forms": [
            "list ruleset",
            "list table FAMILY TABLE",
            "list chain FAMILY TABLE CHAIN",
        ],
    },
    "ip": {
        "objects": ["addr", "address", "link", "route", "rule", "neigh", "neighbour"],
        "verbs": ["show", "list", "ls"],
    },
    "tc": {"objects": ["qdisc", "class", "filter"], "verbs": ["show", "ls", "list"]},
}

_IP_FAMILY_OPTS = frozenset({"-4", "-6"})
_IP_OBJECTS = {
    "addr": "addr",
    "address": "addr",
    "link": "link",
    "route": "route",
    "rule": "rule",
    "neigh": "neigh",
    "neighbour": "neigh",
}
_IP_SHOW_VERBS = frozenset({"show", "list", "ls"})
_IP_SELECTOR_KEYS = frozenset({"dev", "table", "scope", "to", "from", "proto"})
_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,40}$")

_TC_OBJECTS = frozenset({"qdisc", "class", "filter"})
_TC_SHOW_VERBS = frozenset({"show", "ls", "list"})
_TC_SELECTOR_KEYS = frozenset({"dev", "parent"})
_TC_BARE_SELECTORS = frozenset({"ingress", "root"})

_NFT_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,62}$")
_IPTABLES_COMMANDS = frozenset({"iptables", "iptables-save"})

DANGEROUS_PATTERNS = SHELL_DANGEROUS_CHARS


def _reject(message: str) -> tuple[bool, str, list[str]]:
    return False, message, []


def _safe_value(token: str) -> bool:
    return bool(_SAFE_VALUE_RE.match(token)) and ".." not in token


def _validate_ip(args: list[str]) -> tuple[bool, str, list[str]]:
    canonical = ["ip"]
    pos = 0
    while pos < len(args) and args[pos] in _IP_FAMILY_OPTS:
        canonical.append(args[pos])
        pos += 1
    if pos >= len(args):
        return _reject(
            "ip commands must include a valid subcommand (addr, link, route, rule, neigh)"
        )
    obj = args[pos]
    pos += 1
    if obj not in _IP_OBJECTS:
        return _reject(
            f"ip subcommand '{obj}' is not allowed (addr, link, route, rule, neigh)"
        )
    canonical.append(_IP_OBJECTS[obj])

    if pos < len(args):
        verb = args[pos]
        if verb not in _IP_SHOW_VERBS:
            return _reject(
                f"ip {obj} '{verb}' is not allowed (only show/list/ls; write operations are blocked)"
            )
        canonical.append("show")
        pos += 1
        if pos < len(args) and args[pos] not in _IP_SELECTOR_KEYS:
            if not _safe_value(args[pos]):
                return _reject(f"Argument '{args[pos]}' is not allowed")
            canonical.append(args[pos])
            pos += 1
        while pos < len(args):
            key = args[pos]
            if key not in _IP_SELECTOR_KEYS or pos + 1 >= len(args):
                return _reject(f"Argument '{key}' is not allowed after ip {obj} show")
            value = args[pos + 1]
            if not _safe_value(value):
                return _reject(f"Argument '{value}' is not allowed")
            canonical += [key, value]
            pos += 2
    return True, "", canonical


def _validate_tc(args: list[str]) -> tuple[bool, str, list[str]]:
    if not args or args[0] not in _TC_OBJECTS:
        return _reject("tc commands must start with qdisc, class or filter")
    if len(args) < 2 or args[1] not in _TC_SHOW_VERBS:
        return _reject("tc commands must include 'show'")
    canonical = ["tc", args[0], "show"]
    pos = 2
    while pos < len(args):
        tok = args[pos]
        if tok in _TC_BARE_SELECTORS:
            canonical.append(tok)
            pos += 1
            continue
        if tok not in _TC_SELECTOR_KEYS or pos + 1 >= len(args):
            return _reject(f"Argument '{tok}' is not allowed after tc {args[0]} show")
        value = args[pos + 1]
        if not _safe_value(value):
            return _reject(f"Argument '{value}' is not allowed")
        canonical += [tok, value]
        pos += 2
    return True, "", canonical


def _validate_nft(args: list[str]) -> tuple[bool, str, list[str]]:
    if not args or args[0] != "list":
        return _reject("nft commands must start with 'list' (read-only)")
    rest = args[1:]
    if rest == ["ruleset"]:
        return True, "", ["nft", "list", "ruleset"]
    if not rest or rest[0] not in ("table", "chain"):
        return _reject(
            "nft list accepts only: ruleset, table FAMILY TABLE, "
            "chain FAMILY TABLE CHAIN"
        )
    obj = rest[0]
    want = 3 if obj == "table" else 4
    if len(rest) != want:
        return _reject(
            "Usage: nft list table FAMILY TABLE | nft list chain FAMILY TABLE CHAIN"
        )
    from ...network.netfilter import names as nft_names

    owned_tables = {f"{fam} {tbl}" for fam, tbl in nft_names.OWNED_TABLES}
    table_key = f"{rest[1]} {rest[2]}"
    if table_key not in owned_tables:
        owned = ", ".join(sorted(owned_tables))
        return _reject(f"Table '{table_key}' is not one of GADNET's ({owned})")
    if obj == "chain" and not _NFT_IDENT_RE.match(rest[3]):
        return _reject(f"Argument '{rest[3]}' is not a valid chain name")
    return True, "", ["nft", "list", *rest]


_GRAMMARS = {
    "nft": _validate_nft,
    "ip": _validate_ip,
    "tc": _validate_tc,
}


def validate_terminal_command(command: str) -> tuple[bool, str, list[str]]:
    for pattern in DANGEROUS_PATTERNS:
        if pattern in command:
            return False, f"Command contains blocked character: '{pattern}'", []

    try:
        parts = shlex.split(command, posix=True)
    except ValueError as e:
        return False, f"Malformed command quoting: {e}", []
    if not parts:
        return False, "Empty command", []

    base_cmd = parts[0]
    args = parts[1:]

    if base_cmd in _IPTABLES_COMMANDS:
        return (
            False,
            "Legacy iptables commands have been retired; this router runs native nftables. "
            "Use 'nft list ruleset', 'nft list table inet gadnet' or "
            "'nft list chain inet gadnet CHAIN'.",
            [],
        )

    if base_cmd not in _GRAMMARS:
        return (
            False,
            f"Command '{base_cmd}' is not allowed. Only nft list, ip, and tc read commands are permitted.",
            [],
        )

    for arg in args:
        if not arg.isascii() or not arg.isprintable():
            return False, f"Argument '{arg!r}' contains non-printable characters", []

    return _GRAMMARS[base_cmd](args)


async def _enforce_terminal_rate_limit(username: str) -> None:
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"firewall_terminal:{username}",
        max_requests=TERMINAL_RATE_LIMIT_MAX,
        window_seconds=TERMINAL_RATE_LIMIT_WINDOW_SECONDS,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before running another "
                "terminal command."
            )
            % {"remaining": remaining}
        )


async def _run_terminal_command(
    cmd_parts: list[str], username: str
) -> tuple[int, str, str]:
    base_cmd = cmd_parts[0]
    if base_cmd == "nft":
        return await _run_nft_view(cmd_parts)
    return await _command_validator.execute_validated_command(
        cmd_parts,
        category=CommandCategory.NETWORK,
        timeout=30,
        admin_username=username,
    )


def _text_block(lines: list[str], start: int, indent: str) -> list[str]:
    for end in range(start + 1, len(lines)):
        if lines[end] == f"{indent}}}":
            return lines[start : end + 1]
    return lines[start:]


def _slice_ruleset(text: str, argv: list[str]) -> str | None:
    if argv[2:3] == ["ruleset"]:
        return text
    lines = text.splitlines()
    header = f"table {argv[3]} {argv[4]} {{"
    try:
        t_start = lines.index(header)
    except ValueError:
        return None
    table = _text_block(lines, t_start, "")
    if argv[2] == "table":
        return "\n".join(table) + "\n"
    chain_header = f"\tchain {argv[5]} {{"
    try:
        c_start = table.index(chain_header)
    except ValueError:
        return None
    chain = _text_block(table, c_start, "\t")
    return "\n".join([header, *chain, "}"]) + "\n"


async def _run_nft_view(argv: list[str]) -> tuple[int, str, str]:
    from ...network.netfilter import nft

    try:
        text = await nft.list_ruleset_text()
    except nft.NftError as exc:
        return 1, "", str(exc)
    out = _slice_ruleset(text, argv)
    if out is None:
        what = " ".join(argv[2:])
        return 1, "", f"Error: No such file or directory ({what})"
    return 0, out, ""


@firewall_terminal_router.post(
    "/firewall/terminal/execute",
    response_model=TerminalCommandResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Execute a whitelisted terminal command",
)
async def execute_terminal_command(
    request: TerminalCommandRequest,
    current_user: User = Depends(require_roles(["admin"])),
) -> TerminalCommandResponse:
    command = request.command

    logger.info(f"Terminal command requested by {current_user.username}: {command}")

    if command.lower() in ["help", "clear"]:
        return TerminalCommandResponse(success=True, output="", error="")

    await _enforce_terminal_rate_limit(current_user.username)

    is_valid, error_msg, cmd_parts = validate_terminal_command(command)
    if not is_valid:
        logger.warning(
            f"Terminal command blocked for {current_user.username}: {command} - {error_msg}"
        )
        return TerminalCommandResponse(success=False, output="", error=error_msg)

    try:
        returncode, stdout, stderr = await _run_terminal_command(
            cmd_parts, current_user.username
        )

        await audit_logger.log_security_event(
            event_type="firewall_terminal_command",
            username=current_user.username,
            details={
                "command_summary": command[:200],
                "argv": " ".join(cmd_parts)[:200],
                "exit_code": returncode,
            },
            severity="high",
        )

        if returncode != 0:
            logger.warning(
                f"Terminal command failed for {current_user.username}: {command} - {stderr}"
            )
            return TerminalCommandResponse(
                success=False,
                output="",
                error=stderr or f"Command exited with code {returncode}",
            )

        logger.info(
            f"Terminal command succeeded for {current_user.username}: {command}"
        )
        return TerminalCommandResponse(success=True, output=stdout, error="")

    except Exception as e:
        logger.error(
            f"Terminal command error for {current_user.username}: {command} - {e}",
            exc_info=True,
        )
        await audit_logger.log_security_event(
            event_type="firewall_terminal_command",
            username=current_user.username,
            details={
                "command_summary": command[:200],
                "exit_code": -1,
                "error": str(e)[:200],
            },
            severity="high",
        )
        return TerminalCommandResponse(
            success=False, output="", error=f"Command execution error: {e!s}"
        )


class FirewallReloadResponse(BaseModel):

    success: bool
    message: str


@firewall_terminal_router.post(
    "/firewall/reload",
    response_model=FirewallReloadResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Reload firewall rules from zone configs",
)
async def reload_firewall(
    current_user: User = Depends(require_roles(["admin"])),
) -> FirewallReloadResponse:
    logger.warning(f"Firewall reload requested by {current_user.username}")
    try:
        from ...network.firewall import firewall_manager

        await firewall_manager.initialize_firewall()
    except Exception as e:
        logger.exception(f"Firewall reload failed for {current_user.username}: {e}")
        await audit_logger.log_security_event(
            event_type="firewall_reload_failed",
            username=current_user.username,
            details={"error": str(e)[:200]},
            severity="critical",
        )
        raise HTTPInternalError(detail=_("Firewall reload failed")) from e

    await audit_logger.log_security_event(
        event_type="firewall_reloaded",
        username=current_user.username,
        details={"trigger": "admin_api"},
        severity="high",
    )
    return FirewallReloadResponse(
        success=True, message=_("Firewall rules reloaded from zone configs")
    )
