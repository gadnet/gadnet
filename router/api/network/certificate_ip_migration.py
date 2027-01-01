import asyncio
import json
from copy import deepcopy
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any, Literal, Protocol
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..core.db_utils.bytes_json import canonical_json
from ..core.exceptions import NetworkError
from ..infrastructure.logging.logger_factory import get_module_logger
from .certificate_grants import (
    GRANT_JOURNAL_PREFIX,
    GRANT_MOVE_PREFIX,
    GRANT_RETIRE_PREFIX,
    GrantDatabase,
    certificate_grant_replay_allowed,
    managed_grant_token,
    parse_certificate_retirement,
    parse_grant_journal,
    prune_certificate_grant,
)
from .firewall_models import FirewallChain, FirewallRule

Phase = Literal["prepared", "applying", "rollback", "committed"]


class MigrationDatabase(GrantDatabase, Protocol):
    async def set_durable(
        self, key: str, value: Any, expire: int | None = None
    ) -> bool: ...
    async def confirm_durable_candidates(
        self, key: str, candidates: list[Any]
    ) -> bool: ...


class MigrationKernel(Protocol):
    async def _apply_rule(self, rule: FirewallRule) -> bool: ...
    async def _remove_rule(self, rule: FirewallRule) -> bool: ...


def expired(rule: FirewallRule) -> bool:
    return rule.expires_at is not None and (
        rule.expires_at.tzinfo is None or rule.expires_at <= datetime.now(UTC)
    )


class MovePointer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str
    before: dict[str, Any] | None
    after: dict[str, Any] | None


def serial_prefix(rule_id: str) -> str:
    parts = rule_id.split("_")
    if len(parts) < 4 or parts[0] != "cert":
        raise ValueError("Invalid versioned certificate rule identity")
    prefix = parts[2] if parts[1] == "admin" else parts[1]
    if not 1 <= len(prefix) <= 16:
        raise ValueError("Invalid certificate identity prefix")
    return prefix


class IPMove(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1] = 1
    token: str = Field(min_length=33, max_length=33)
    operation: str = Field(min_length=32, max_length=32)
    phase: Phase = "prepared"
    targets_possible: bool = Field(default=False, strict=True)
    old_ip: str
    new_ip: str
    sources: list[FirewallRule] = Field(min_length=1, max_length=2)
    targets: list[FirewallRule] = Field(min_length=1, max_length=2)
    source_records: list[dict[str, Any]] = Field(min_length=1, max_length=2)
    target_records: list[dict[str, Any]] = Field(min_length=1, max_length=2)
    before_grant: dict[str, Any]
    rollback_grant: dict[str, Any]
    target_grant: dict[str, Any]
    pointers: list[MovePointer] = Field(max_length=2)
    target_guard: dict[str, Any] | None

    @model_validator(mode="after")
    def validate_owned_transition(self) -> "IPMove":
        self._validate_addresses()
        ids = self._validate_rules()
        self._validate_records()
        self._validate_grants(ids)
        self._validate_phase()
        self._validate_pointers(ids)
        return self

    def _validate_addresses(self) -> None:
        if (
            str(ip_address(self.old_ip)) != self.old_ip
            or str(ip_address(self.new_ip)) != self.new_ip
        ):
            raise ValueError("Noncanonical migration address")
        if self.old_ip == self.new_ip or len(self.sources) != len(self.targets):
            raise ValueError("Invalid migration endpoints")

    def _validate_rules(self) -> list[str]:
        ids = [rule.rule_id for rule in self.sources]
        if len(set(ids)) != len(ids):
            raise ValueError("Duplicate migration identity")
        for source, target in zip(self.sources, self.targets, strict=True):
            expected = source.model_copy(
                update={
                    "source_ip": self.new_ip,
                    "comment": (
                        source.comment.replace(self.old_ip, self.new_ip)
                        if source.comment
                        else None
                    ),
                }
            )
            if (
                serial_prefix(source.rule_id) != serial_prefix(self.sources[0].rule_id)
                or managed_grant_token(source.rule_id) != self.token
                or source.source_ip != self.old_ip
                or target != expected
            ):
                raise ValueError("Migration changes ownership or policy")
        return ids

    def _validate_records(self) -> None:
        for models, records in (
            (self.sources, self.source_records),
            (self.targets, self.target_records),
        ):
            if len(models) != len(records):
                raise ValueError("Migration record count mismatch")
            for model, record in zip(models, records, strict=True):
                if (
                    set(record) - FirewallRule.model_fields.keys()
                    or FirewallRule.model_validate(record) != model
                ):
                    raise ValueError("Inconsistent migration record snapshot")

    def _validate_phase(self) -> None:
        if self.phase == "prepared" and self.targets_possible:
            raise ValueError("Prepared migration cannot have targets")
        if self.phase in ("applying", "committed") and not self.targets_possible:
            raise ValueError("Missing target application phase")

    def _validate_pointers(self, ids: list[str]) -> None:
        for pointer in self.pointers:
            if pointer.key not in (
                f"firewall_ip_rule:{self.old_ip}",
                f"firewall_ip_rule:{self.new_ip}",
            ):
                raise ValueError("Foreign migration pointer")
            for value in (pointer.before, pointer.after):
                if value is not None and value.get("rule_id") not in ids:
                    raise ValueError("Foreign pointer owner")
        if len({pointer.key for pointer in self.pointers}) != len(self.pointers):
            raise ValueError("Duplicate pointer")
        self._validate_pointer_pair()
        self._validate_target_guard(ids)

    def _validate_pointer_pair(self) -> None:
        if not self.pointers:
            return
        if len(self.pointers) != 2:
            raise ValueError("Migration pointer pair is incomplete")
        by_key = {pointer.key: pointer for pointer in self.pointers}
        source, target = (
            by_key[f"firewall_ip_rule:{self.old_ip}"],
            by_key[f"firewall_ip_rule:{self.new_ip}"],
        )
        if (
            source.before is None
            or source.after is not None
            or target.after != source.before
        ):
            raise ValueError("Migration changes pointer identity")
        serial = source.before.get("certificate_serial")
        serial16 = serial_prefix(self.sources[0].rule_id)
        if not isinstance(serial, str) or not serial or serial[:16] != serial16:
            raise ValueError("Migration pointer has a foreign certificate")
        if (
            target.before is not None
            and target.before.get("certificate_serial") != serial
        ):
            raise ValueError("Migration target has another certificate")
        if self.target_guard != target.before:
            raise ValueError("Inconsistent target ownership guard")

    def _validate_target_guard(self, ids: list[str]) -> None:
        if self.target_guard is None:
            return
        if self.target_guard.get("rule_id") not in ids:
            raise ValueError("Target guard has a foreign owner")
        serial = self.target_guard.get("certificate_serial")
        if not isinstance(serial, str) or serial[:16] != serial_prefix(
            self.sources[0].rule_id
        ):
            raise ValueError("Target guard has another certificate")

    def _validate_grants(self, ids: list[str]) -> None:
        parsed = [
            parse_grant_journal(self.token, value)
            for value in (self.before_grant, self.rollback_grant, self.target_grant)
        ]
        if any(value is None or value[0] != "active" for value in parsed):
            raise ValueError("Migration needs active grant snapshots")
        maps = [
            {r.rule_id: r for r in value[1]} for value in parsed if value is not None
        ]
        if (
            not (maps[0].keys() == maps[1].keys() == maps[2].keys())
            or not set(ids) <= maps[0].keys()
        ):
            raise ValueError("Migration changes grant membership")
        for source, target in zip(self.sources, self.targets, strict=True):
            if maps[1][source.rule_id] != source or maps[2][target.rule_id] != target:
                raise ValueError("Inconsistent migration snapshots")
        self._validate_grant_metadata(ids)

    def _validate_grant_metadata(self, ids: list[str]) -> None:
        before = {
            key: value for key, value in self.before_grant.items() if key != "rules"
        }
        rollback = {
            key: value for key, value in self.rollback_grant.items() if key != "rules"
        }
        target = {
            key: value
            for key, value in self.target_grant.items()
            if key not in ("rules", "last_ip_move")
        }
        expected = {
            key: value for key, value in rollback.items() if key != "last_ip_move"
        }
        if before != rollback or target != expected:
            raise ValueError("Migration changes grant metadata")
        last = {
            "from": self.old_ip,
            "to": self.new_ip,
            "members": ids,
            "operation": self.operation,
        }
        if self.target_grant.get("last_ip_move") != last:
            raise ValueError("Migration acknowledgement does not match its operation")
        rows = [
            {row["rule_id"]: row for row in value["rules"]}
            for value in (self.before_grant, self.rollback_grant, self.target_grant)
        ]
        for rule_id in rows[0]:
            values = [row[rule_id] for row in rows]
            if rule_id in ids:
                values = [
                    {
                        key: value
                        for key, value in row.items()
                        if key not in FirewallRule.model_fields
                    }
                    for row in values
                ]
            if not values[0] == values[1] == values[2]:
                raise ValueError("Migration changes excluded or unknown member data")

    @property
    def key(self) -> str:
        return GRANT_MOVE_PREFIX + self.token


def parse_move(token: str, value: Any) -> IPMove:
    if (
        not isinstance(value, dict)
        or type(value.get("version")) is not int
        or type(value.get("targets_possible")) is not bool
    ):
        raise NetworkError("Invalid migration journal version")
    plan = IPMove.model_validate(value)
    if plan.token != token:
        raise NetworkError("Migration journal identity mismatch")
    return plan


class CertificateIPMigration:
    def __init__(self, database: MigrationDatabase, kernel: MigrationKernel):
        self.database = database
        self.kernel = kernel

    async def load(self, token: str) -> IPMove | None:
        key = GRANT_MOVE_PREFIX + token
        value = await self.database.get(key)
        if value is None:
            if await self.database.confirm_durable_value(key, None) is not True:
                raise NetworkError("Unconfirmed migration journal absence")
            return None
        plan = parse_move(token, value)
        if await self.database.confirm_durable_value(key, value) is not True:
            if (
                await self.database.confirm_durable_candidates(key, [None, value])
                is not True
            ):
                raise NetworkError("Divergent migration journal")
            await self._seal(plan)
        return plan

    async def prepare(
        self, requested: FirewallRule, old_ip: str, new_ip: str
    ) -> IPMove:
        token = managed_grant_token(requested.rule_id)
        if token is None:
            raise NetworkError("Migration needs a versioned grant")
        key = GRANT_JOURNAL_PREFIX + token
        value = await self.database.get(key)
        parsed = parse_grant_journal(token, value)
        if (
            parsed is None
            or parsed[0] != "active"
            or await self.database.confirm_durable_value(key, value) is not True
        ):
            raise NetworkError("Migration grant is not confirmed active")
        value = json.loads(canonical_json(value))
        sources, source_records = await self._sources(parsed[1], old_ip)
        if requested.rule_id not in {r.rule_id for r in sources}:
            raise NetworkError("Requested member is not active")
        await self._check_input_references(requested, parsed[1], old_ip)
        targets = [
            r.model_copy(
                update={
                    "source_ip": new_ip,
                    "comment": r.comment.replace(old_ip, new_ip) if r.comment else None,
                }
            )
            for r in sources
        ]
        target_records = [
            {**record, "source_ip": new_ip, "comment": target.comment}
            for record, target in zip(source_records, targets, strict=True)
        ]
        rollback = deepcopy(value)
        source_map = {r.rule_id: r for r in sources}
        rollback["rules"] = [
            (
                {**row, **source_map[row["rule_id"]].model_dump(mode="json")}
                if row["rule_id"] in source_map
                else deepcopy(row)
            )
            for row in value["rules"]
        ]
        target = deepcopy(rollback)
        target_map = {r.rule_id: r for r in targets}
        target["rules"] = [
            (
                {**row, **target_map[row["rule_id"]].model_dump(mode="json")}
                if row["rule_id"] in target_map
                else deepcopy(row)
            )
            for row in rollback["rules"]
        ]
        operation = uuid4().hex
        target["last_ip_move"] = {
            "from": old_ip,
            "to": new_ip,
            "members": list(source_map),
            "operation": operation,
        }
        pointers, target_guard = await self._pointers(sources, old_ip, new_ip)
        return IPMove(
            token=token,
            operation=operation,
            old_ip=old_ip,
            new_ip=new_ip,
            sources=sources,
            targets=targets,
            source_records=source_records,
            target_records=target_records,
            before_grant=value,
            rollback_grant=rollback,
            target_grant=target,
            pointers=pointers,
            target_guard=target_guard,
        )

    async def _sources(
        self, members: list[FirewallRule], old_ip: str
    ) -> tuple[list[FirewallRule], list[dict[str, Any]]]:
        result, records = [], []
        for member in members:
            retire_key = GRANT_RETIRE_PREFIX + member.rule_id
            if await self.database.confirm_durable_value(retire_key, None) is not True:
                value = await self.database.get(retire_key)
                if (
                    parse_certificate_retirement(member.rule_id, value) is None
                    or await self.database.confirm_durable_value(retire_key, value)
                    is not True
                ):
                    raise NetworkError("Ambiguous peer retirement")
                continue
            key = f"firewall_rule:{member.rule_id}"
            value = await self.database.get(key)
            rule = FirewallRule.model_validate(value)
            if (
                rule.rule_id != member.rule_id
                or rule.source_ip != old_ip
                or expired(rule)
            ):
                raise NetworkError("Migration source changed or expired")
            if not await certificate_grant_replay_allowed(self.database, rule, value):
                raise NetworkError("Migration source is not authorized")
            if set(value) - FirewallRule.model_fields.keys():
                raise NetworkError("Migration source has unknown fields")
            result.append(rule)
            records.append(json.loads(canonical_json(value)))
        return result, records

    async def _check_input_references(
        self, requested: FirewallRule, members: list[FirewallRule], old_ip: str
    ) -> None:
        parts = requested.rule_id.split("_")
        serial = parts[2] if parts[1] == "admin" else parts[1]
        references = (
            await self.database.get(f"firewall_ref:cert_admin_input_{serial}") or []
        )
        if not isinstance(references, list):
            raise NetworkError("Invalid INPUT reference index")
        owned = {r.rule_id for r in members}
        for rule_id in references:
            if rule_id in owned:
                continue
            key = f"firewall_rule:{rule_id}"
            value = await self.database.get(key)
            if value is None:
                if await self.database.confirm_durable_value(key, None) is not True:
                    raise NetworkError("Unknown INPUT predecessor")
            elif isinstance(value, dict) and value.get("source_ip") == old_ip:
                raise NetworkError("INPUT predecessor requires legacy reconciliation")

    async def _pointers(
        self, sources: list[FirewallRule], old_ip: str, new_ip: str
    ) -> tuple[list[MovePointer], dict[str, Any] | None]:
        old_key, new_key = f"firewall_ip_rule:{old_ip}", f"firewall_ip_rule:{new_ip}"
        before = await self.database.get(old_key)
        if await self.database.confirm_durable_value(old_key, before) is not True:
            raise NetworkError("Unconfirmed source reverse lookup")
        before = json.loads(canonical_json(before))
        ids = {r.rule_id for r in sources}
        previous_target = await self.database.get(new_key)
        if (
            await self.database.confirm_durable_value(new_key, previous_target)
            is not True
        ):
            raise NetworkError("Unconfirmed target reverse lookup")
        if previous_target is not None and (
            not isinstance(previous_target, dict)
            or previous_target.get("rule_id") not in ids
        ):
            raise NetworkError("Target reverse lookup has another owner")
        previous_target = json.loads(canonical_json(previous_target))
        if not isinstance(before, dict) or before.get("rule_id") not in ids:
            return [], previous_target
        if (
            not isinstance(before.get("certificate_serial"), str)
            or not before["certificate_serial"]
        ):
            raise NetworkError("Invalid certificate reverse identity")
        return [
            MovePointer(key=old_key, before=before, after=None),
            MovePointer(key=new_key, before=previous_target, after=before),
        ], previous_target

    async def completed(
        self, token: str, rule_id: str, old_ip: str, new_ip: str
    ) -> bool:
        value = await self.database.get(GRANT_JOURNAL_PREFIX + token)
        if not isinstance(value, dict):
            return False
        last = value.get("last_ip_move")
        if (
            not isinstance(last, dict)
            or last.get("from") != old_ip
            or last.get("to") != new_ip
        ):
            return False
        members = last.get("members")
        if (
            not isinstance(members, list)
            or not 1 <= len(members) <= 2
            or rule_id not in members
        ):
            return False
        for member in members:
            raw = await self.database.get(f"firewall_rule:{member}")
            rule = FirewallRule.model_validate(raw)
            if rule.rule_id != member or rule.source_ip != new_ip or expired(rule):
                return False
            if not await certificate_grant_replay_allowed(self.database, rule, raw):
                return False
        return True

    async def _seal(self, plan: IPMove, previous: list[IPMove] | None = None) -> None:
        value = plan.model_dump(mode="json")
        candidates = [None, value]
        for old in previous or []:
            snapshot = old.model_dump(mode="json")
            if snapshot not in candidates:
                candidates.append(snapshot)
        if (
            await self.database.confirm_durable_candidates(plan.key, candidates)
            is not True
        ):
            raise NetworkError("Migration phase has an unexpected owner")
        if await self.database.set_durable(plan.key, value) is not True:
            raise NetworkError("Migration phase persistence unconfirmed")

    async def _eligible(self, plan: IPMove) -> None:
        for source, target in zip(plan.sources, plan.targets, strict=True):
            if (
                await self.database.confirm_durable_value(
                    GRANT_RETIRE_PREFIX + source.rule_id, None
                )
                is not True
            ):
                raise NetworkError("Migration member has retirement intent")
            if (
                await self.database.confirm_durable_candidates(
                    f"firewall_rule:{source.rule_id}",
                    [
                        None,
                        plan.source_records[plan.sources.index(source)],
                        plan.target_records[plan.sources.index(source)],
                    ],
                )
                is not True
            ):
                raise NetworkError("Migration preserves an unexpected rule holder")
        if (
            await self.database.confirm_durable_candidates(
                GRANT_JOURNAL_PREFIX + plan.token,
                [None, plan.before_grant, plan.rollback_grant, plan.target_grant],
            )
            is not True
        ):
            raise NetworkError("Migration preserves an unexpected grant")
        if (
            not plan.pointers
            and await self.database.confirm_durable_candidates(
                f"firewall_ip_rule:{plan.new_ip}", [None, plan.target_guard]
            )
            is not True
        ):
            raise NetworkError("Migration preserves an unexpected target owner")
        for pointer in plan.pointers:
            if (
                await self.database.confirm_durable_candidates(
                    pointer.key, [None, pointer.before, pointer.after]
                )
                is not True
            ):
                raise NetworkError("Migration preserves an unexpected pointer owner")

    async def move(self, plan: IPMove) -> bool:
        prepared, committed = False, False
        confirmed = plan
        try:
            await self._eligible(plan)
            await self._seal(plan)
            prepared = True
            await self._remove(plan.sources)
            plan = plan.model_copy(
                update={"phase": "applying", "targets_possible": True}
            )
            await self._seal(plan, previous=[confirmed])
            confirmed = plan
            await self._apply(plan.targets)
            if any(expired(rule) for rule in plan.targets):
                raise NetworkError("Grant expired during migration")
            await self._write_state(plan, forward=True)
            if any(expired(rule) for rule in plan.targets):
                raise NetworkError("Grant expired while persisting migration")
            plan = plan.model_copy(update={"phase": "committed"})
            await self._seal(plan, previous=[confirmed])
            committed = True
            await self._delete(plan)
            return True
        except (Exception, asyncio.CancelledError):
            if prepared and not committed:
                rollback = plan.model_copy(update={"phase": "rollback"})
                try:
                    await self._seal(rollback, previous=[confirmed, plan])
                    await self.recover(rollback, batch=False)
                except Exception as exc:
                    get_module_logger(__name__).error(
                        "Certificate IP rollback pending: %s", exc
                    )
            raise

    async def recover(self, plan: IPMove, *, batch: bool) -> None:
        await self._eligible(plan)
        forward = plan.phase == "committed"
        if forward:
            await self._remove(plan.sources)
            await self._apply(plan.targets)
        else:
            if plan.targets_possible:
                await self._remove(plan.targets)
            await self._apply(plan.sources)
        if not batch:
            await self._write_state(plan, forward=forward)
            await self._delete(plan)

    async def _remove(self, rules: list[FirewallRule]) -> None:
        for rule in rules:
            if await self.kernel._remove_rule(rule) is not True:
                raise NetworkError("Migration kernel removal unconfirmed")

    async def _apply(self, rules: list[FirewallRule]) -> None:
        for rule in rules:
            if expired(rule):
                if await self.kernel._remove_rule(rule) is not True:
                    raise NetworkError("Expired migration rule cleanup unconfirmed")
            elif await self.kernel._apply_rule(rule) is not True:
                raise NetworkError("Migration kernel application unconfirmed")

    async def _write_state(self, plan: IPMove, *, forward: bool) -> None:
        rules = plan.targets if forward else plan.sources
        records = plan.target_records if forward else plan.source_records
        for rule, record in zip(rules, records, strict=True):
            key = f"firewall_rule:{rule.rule_id}"
            was_expired = expired(rule)
            if was_expired and await self.kernel._remove_rule(rule) is not True:
                raise NetworkError("Expired migration kernel cleanup unconfirmed")
            success = (
                await self.database.delete_durable(key)
                if was_expired
                else await self.database.set_durable(key, record)
            )
            if success is not True:
                raise NetworkError("Migration rule persistence unconfirmed")
        journal = plan.target_grant if forward else plan.rollback_grant
        if (
            await self.database.set_durable(GRANT_JOURNAL_PREFIX + plan.token, journal)
            is not True
        ):
            raise NetworkError("Migration grant persistence unconfirmed")
        for pointer in plan.pointers:
            await self._write_pointer(pointer, rules, forward=forward)

    async def _write_pointer(
        self, pointer: MovePointer, rules: list[FirewallRule], *, forward: bool
    ) -> None:
        value = pointer.after if forward else pointer.before
        owner = next(
            (
                r
                for r in rules
                if value is not None and r.rule_id == value.get("rule_id")
            ),
            None,
        )
        if value is None or (owner is not None and expired(owner)):
            success = await self.database.delete_durable(pointer.key)
        else:
            ttl = (
                max(1, int((owner.expires_at - datetime.now(UTC)).total_seconds()))
                if owner and owner.expires_at
                else None
            )
            success = await self.database.set_durable(pointer.key, value, expire=ttl)
        if success is not True:
            raise NetworkError("Migration pointer persistence unconfirmed")

    async def _delete(self, plan: IPMove) -> None:
        if (
            await self.database.confirm_durable_candidates(
                plan.key, [None, plan.model_dump(mode="json")]
            )
            is not True
        ):
            raise NetworkError("Migration finalization preserves an unexpected owner")
        if await self.database.delete_durable(plan.key) is not True:
            raise NetworkError("Migration finalization unconfirmed")
        if any(expired(rule) for rule in [*plan.sources, *plan.targets]):
            try:
                await prune_certificate_grant(self.database, plan.sources[0].rule_id)
            except Exception as exc:
                get_module_logger(__name__).warning(
                    "Expired migration journal cleanup pending: %s", exc
                )
