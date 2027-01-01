import re
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from ..core.exceptions import NetworkError
from ..infrastructure.logging.logger_factory import get_module_logger
from .firewall_models import FirewallChain, FirewallRule

GRANT_JOURNAL_PREFIX = "firewall_cert_grant:"
GRANT_RETIRE_PREFIX = "firewall_cert_retire:"
GRANT_MOVE_PREFIX = "firewall_cert_move:"
_TOKEN = re.compile(r"g[0-9a-f]{32}\Z")


class GrantDatabase(Protocol):
    async def get(self, key: str) -> Any: ...
    async def confirm_durable_value(self, key: str, value: Any) -> bool: ...
    async def delete_durable(self, key: str) -> bool: ...
    async def set_durable(self, key: str, value: Any) -> bool: ...


def managed_grant_token(rule_id: str) -> str | None:
    token = rule_id.rsplit("_", 1)[-1]
    return token if rule_id.startswith("cert_") and _TOKEN.fullmatch(token) else None


def grant_journal(
    rules: list[FirewallRule], state: Literal["pending", "active"]
) -> dict[str, Any]:
    return {
        "version": 1,
        "state": state,
        "rules": [r.model_dump(mode="json") for r in rules],
    }


def parse_grant_journal(
    token: str, value: Any
) -> tuple[str, list[FirewallRule]] | None:
    if not _TOKEN.fullmatch(token) or not isinstance(value, dict):
        return None
    if type(value.get("version")) is not int or value["version"] != 1:
        return None
    state, rows = value.get("state"), value.get("rules")
    if (
        state not in ("pending", "active")
        or not isinstance(rows, list)
        or not 1 <= len(rows) <= 2
    ):
        return None
    try:
        rules = [FirewallRule.model_validate(row) for row in rows]
    except (ValueError, TypeError):
        return None
    if len({r.rule_id for r in rules}) != len(rules):
        return None
    if any(
        managed_grant_token(r.rule_id) != token
        or r.created_by != "certificate_auth"
        or r.chain not in (FirewallChain.FORWARD, FirewallChain.INPUT)
        for r in rules
    ):
        return None
    return state, rules


async def certificate_grant_replay_allowed(
    database: GrantDatabase, rule: FirewallRule, record: dict[str, Any]
) -> bool:
    token = managed_grant_token(rule.rule_id)
    if token is None and not rule.rule_id.startswith("cert_"):
        return True
    expiry = rule.expires_at
    if expiry is not None:
        if expiry.tzinfo is None:
            if token is not None:
                return False
            expiry = expiry.replace(tzinfo=UTC)
        if expiry <= datetime.now(UTC):
            return False
    if token is None:
        return True
    if (
        await database.confirm_durable_value(GRANT_RETIRE_PREFIX + rule.rule_id, None)
        is not True
    ):
        return False
    if (
        await database.confirm_durable_value(GRANT_MOVE_PREFIX + token, None)
        is not True
    ):
        return False
    key = GRANT_JOURNAL_PREFIX + token
    value = await database.get(key)
    parsed = parse_grant_journal(token, value)
    if parsed is None or parsed[0] != "active":
        return False
    if rule.rule_id not in {member.rule_id for member in parsed[1]}:
        return False
    return (
        await database.confirm_durable_value(key, value) is True
        and await database.confirm_durable_value(
            f"firewall_rule:{rule.rule_id}", record
        )
        is True
    )


async def certificate_grant_members_confirmed(
    database: GrantDatabase, rules: list[FirewallRule]
) -> bool:
    for rule in rules:
        key = f"firewall_rule:{rule.rule_id}"
        value = await database.get(key)
        if value is not None:
            try:
                if FirewallRule.model_validate(value) != rule:
                    return False
            except (ValueError, TypeError):
                return False
        if await database.confirm_durable_value(key, value) is not True:
            return False
    return True


async def prune_certificate_grant(database: GrantDatabase, rule_id: str) -> None:
    token = managed_grant_token(rule_id)
    if token is None:
        return
    if (
        await database.confirm_durable_value(GRANT_MOVE_PREFIX + token, None)
        is not True
    ):
        return
    key = GRANT_JOURNAL_PREFIX + token
    value = await database.get(key)
    parsed = parse_grant_journal(token, value)
    if parsed is None or parsed[0] != "active":
        return
    if await database.confirm_durable_value(key, value) is not True:
        return
    for rule in parsed[1]:
        if (
            await database.confirm_durable_value(f"firewall_rule:{rule.rule_id}", None)
            is not True
        ):
            return
    for member in parsed[1]:
        if not await _retirement_completed_or_absent(database, member.rule_id):
            return
    if await database.delete_durable(key) is not True:
        get_module_logger(__name__).warning(
            "Certificate grant journal cleanup unconfirmed: %s", key
        )
        return
    for member in parsed[1]:
        await prune_certificate_retirement(database, member.rule_id)


def parse_certificate_retirement(rule_id: str, value: Any) -> FirewallRule | None:
    if managed_grant_token(rule_id) is None:
        return None
    try:
        rule = FirewallRule.model_validate(value)
    except (ValueError, TypeError):
        return None
    if (
        rule.rule_id != rule_id
        or rule.created_by != "certificate_auth"
        or rule.chain not in (FirewallChain.FORWARD, FirewallChain.INPUT)
    ):
        return None
    return rule


async def _missing_retirement_source(
    database: GrantDatabase, rule_id: str
) -> FirewallRule | None:
    token = managed_grant_token(rule_id)
    key = GRANT_JOURNAL_PREFIX + str(token)
    value = await database.get(key)
    if await database.confirm_durable_value(key, value) is not True:
        raise NetworkError("Certificate grant journal unconfirmed during retirement")
    if value is None:
        return None
    parsed = parse_grant_journal(str(token), value)
    if parsed is None:
        raise NetworkError("Certificate grant journal is invalid during retirement")
    return next((rule for rule in parsed[1] if rule.rule_id == rule_id), None)


async def prepare_certificate_retirement(
    database: GrantDatabase, rule_id: str
) -> FirewallRule | None:
    token = managed_grant_token(rule_id)
    if (
        await database.confirm_durable_value(GRANT_MOVE_PREFIX + str(token), None)
        is not True
    ):
        raise NetworkError("Certificate IP migration is unresolved")
    key = f"firewall_rule:{rule_id}"
    current = await database.get(key)
    if await database.confirm_durable_value(key, current) is not True:
        raise NetworkError("Certificate retirement source unconfirmed")
    retire_key = GRANT_RETIRE_PREFIX + rule_id
    existing = await database.get(retire_key)
    if await database.confirm_durable_value(retire_key, existing) is not True:
        raise NetworkError("Certificate retirement intent unconfirmed")
    rule = (
        parse_certificate_retirement(rule_id, current) if current is not None else None
    )
    if current is not None and rule is None:
        raise NetworkError("Certificate retirement source is invalid")
    if existing is not None:
        marked = parse_certificate_retirement(rule_id, existing)
        if marked is None or (rule is not None and rule != marked):
            raise NetworkError("Certificate retirement source changed")
        return marked
    if rule is None:
        rule = await _missing_retirement_source(database, rule_id)
    if rule is not None:
        if (
            await database.set_durable(retire_key, rule.model_dump(mode="json"))
            is not True
        ):
            raise NetworkError("Certificate retirement intent persistence unconfirmed")
    return rule


async def prune_certificate_retirement(database: GrantDatabase, rule_id: str) -> None:
    token = managed_grant_token(rule_id)
    if token is None:
        return
    if (
        await database.confirm_durable_value(f"firewall_rule:{rule_id}", None)
        is not True
    ):
        return
    if (
        await database.confirm_durable_value(GRANT_JOURNAL_PREFIX + token, None)
        is not True
    ):
        return
    if not await _retirement_completed_or_absent(database, rule_id):
        return
    key = GRANT_RETIRE_PREFIX + rule_id
    if await database.delete_durable(key) is not True:
        get_module_logger(__name__).warning(
            "Certificate retirement cleanup unconfirmed: %s", key
        )


async def _retirement_completed_or_absent(
    database: GrantDatabase, rule_id: str
) -> bool:
    key = GRANT_RETIRE_PREFIX + rule_id
    value = await database.get(key)
    if value is None:
        return await database.confirm_durable_value(key, None) is True
    return (
        isinstance(value, dict)
        and value.get("retirement_complete") is True
        and parse_certificate_retirement(rule_id, value) is not None
        and await database.confirm_durable_value(key, value) is True
    )


async def complete_certificate_retirement(
    database: GrantDatabase, rule: FirewallRule
) -> bool:
    value = {**rule.model_dump(mode="json"), "retirement_complete": True}
    return await database.set_durable(GRANT_RETIRE_PREFIX + rule.rule_id, value) is True
