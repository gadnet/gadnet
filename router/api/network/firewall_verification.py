from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, Field

from .netfilter import names, nft

if TYPE_CHECKING:
    from ..monitoring.nft_state import TableView


class ConnectionRuleRecordCheck(BaseModel):

    status: Literal["present", "mismatch", "unknown", "not_applicable"]
    scope: Literal["connection_rule_tags_chains_verdicts"] = (
        "connection_rule_tags_chains_verdicts"
    )
    checked_rules: int = 0
    missing_rule_ids: list[str] = Field(default_factory=list)
    mismatched_rule_ids: list[str] = Field(default_factory=list)
    condition_scope: Literal["recorded_match_conditions_only"] = (
        "recorded_match_conditions_only"
    )
    condition_status: Literal["matches", "mismatch", "unknown", "not_applicable"] = (
        "unknown"
    )
    mismatched_condition_ids: list[str] = Field(default_factory=list)
    unknown_condition_ids: list[str] = Field(default_factory=list)


class FirewallStructureCheck(BaseModel):

    status: Literal["matches", "mismatch", "unknown", "unsupported", "not_applicable"]
    scope: Literal["forward_dispatch_only"] = "forward_dispatch_only"
    missing_chains: list[str] = Field(default_factory=list)
    connection_rules: ConnectionRuleRecordCheck | None = None
    owner_dispatch_scope: Literal["forward_owner_chain_order"] = (
        "forward_owner_chain_order"
    )
    owner_dispatch_status: Literal["matches", "mismatch", "unknown"] = "unknown"
    mismatched_owner_chains: list[str] = Field(default_factory=list)


async def check_forward_structure(
    *, enforced: bool, device_mac: str | None = None
) -> FirewallStructureCheck:
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS
    from ..monitoring.nft_state import forward_dispatch, read_table
    from .firewall_order import mismatched_forward_owners

    if not enforced:
        return FirewallStructureCheck(status="not_applicable")
    if IS_DEVELOPMENT or IS_WINDOWS:
        return FirewallStructureCheck(status="unknown")
    try:
        async with asyncio.timeout(3):
            view = await read_table(max_age=0)
        dispatch = forward_dispatch(view)
        missing = sorted(set(names.FORWARD_DISPATCH) - set(view.chains))
        unconditional = all(
            isinstance(expression, dict) and set(expression) <= {"counter", "jump"}
            for rule in view.rules
            if rule.chain == names.BASE_FORWARD
            for expression in rule.expr
        )
        matches = (
            dispatch.intact
            and dispatch.rule_count == len(names.FORWARD_DISPATCH)
            and not missing
            and unconditional
        )
        owner_mismatches = mismatched_forward_owners(view)
        result = FirewallStructureCheck(
            status="matches" if matches else "mismatch",
            missing_chains=sorted(set(missing) | set(dispatch.missing)),
            owner_dispatch_status="mismatch" if owner_mismatches else "matches",
            mismatched_owner_chains=owner_mismatches,
        )
        if device_mac:
            result.connection_rules = await check_connection_rule_records(
                device_mac, view
            )
        return result
    except Exception:  # noqa: BLE001
        return FirewallStructureCheck(status="unknown")


async def check_connection_rule_records(
    device_mac: str, view: TableView
) -> ConnectionRuleRecordCheck:
    from ..core.database import db
    from .firewall_conditions import compare_rule_conditions
    from .firewall_models import FirewallRule
    from .firewall_nft import rule_chain, rule_tag
    from .ui.network_map import network_map_service

    try:
        async with asyncio.timeout(3):
            connections = (
                await network_map_service.get_connection_rules_for_verification()
            )
            subject = device_mac.upper().replace("-", ":")
            identifiers: set[str] = set()
            for connection in connections:
                endpoints = {
                    endpoint.upper().replace("-", ":")
                    for endpoint in (
                        connection.from_device,
                        connection.to_device,
                        *getattr(connection, "from_aliases", []),
                        *getattr(connection, "to_aliases", []),
                    )
                }
                if connection.enforced and subject in endpoints:
                    identifiers.update(connection.firewall_rule_ids)
            if not identifiers:
                return ConnectionRuleRecordCheck(
                    status="not_applicable", condition_status="not_applicable"
                )
            ordered_ids = sorted(identifiers)
            values = await db.mget(
                [f"firewall_rule:{identifier}" for identifier in ordered_ids]
            )
            if len(values) != len(ordered_ids):
                return ConnectionRuleRecordCheck(status="unknown")
            records = []
            for identifier, data in zip(ordered_ids, values, strict=True):
                if not isinstance(data, dict):
                    return ConnectionRuleRecordCheck(status="unknown")
                record = FirewallRule(**data)
                if record.rule_id != identifier:
                    return ConnectionRuleRecordCheck(status="unknown")
                records.append(record)
        missing, mismatched = [], []
        condition_mismatches, condition_unknown = [], []
        indexed: dict[str, list[nft.NftRule]] = {
            rule_tag(record.rule_id): [] for record in records
        }
        for live_rule in view.rules:
            tag = live_rule.comment
            while tag:
                if tag in indexed:
                    indexed[tag].append(live_rule)
                tag = tag.rpartition(":")[0]
        for record in records:
            found = indexed[rule_tag(record.rule_id)]
            if not found:
                missing.append(record.rule_id)
                condition_unknown.append(record.rule_id)
            elif (
                len(found) != 1
                or found[0].chain != rule_chain(record)
                or found[0].verdict
                != ("" if record.browser_exception else record.action.value.lower())
            ):
                mismatched.append(record.rule_id)
                condition_unknown.append(record.rule_id)
            else:
                condition = compare_rule_conditions(record, found[0])
                if condition == "mismatch":
                    condition_mismatches.append(record.rule_id)
                elif condition == "unknown":
                    condition_unknown.append(record.rule_id)
        return ConnectionRuleRecordCheck(
            status="mismatch" if missing or mismatched else "present",
            checked_rules=len(records),
            missing_rule_ids=missing,
            mismatched_rule_ids=mismatched,
            condition_status=(
                "mismatch"
                if condition_mismatches
                else "unknown" if condition_unknown else "matches"
            ),
            mismatched_condition_ids=condition_mismatches,
            unknown_condition_ids=condition_unknown,
        )
    except Exception:  # noqa: BLE001
        return ConnectionRuleRecordCheck(status="unknown")
