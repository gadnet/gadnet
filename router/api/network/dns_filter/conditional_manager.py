#!/usr/bin/env python3

import asyncio
import ipaddress
import os
import re as _re
import stat
import uuid
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from math import ceil
from pathlib import Path
from time import monotonic as _monotonic

from ...core.config import IS_DEVELOPMENT, DNSConfig
from ...core.database import db
from ...core.db_utils.constants import TTL_NETWORK_LOG
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ._storage import scan_and_load
from .conditional_l3_enforcer import (
    build_chain_name,
    flush_conntrack,
    has_recent_flow,
    install_block_chain,
    install_port_block,
    list_installed_chains,
    remove_block_chain,
    remove_port_block,
)
from .conditional_subject import (
    Subject,
    SubjectResolver,
    activation_addresses,
    host_address,
    still_in_scope,
)
from .device_keys import device_address, lease_addresses
from .dnsmasq_ipset_generator import (
    TRIGGER_IPSET_V4,
    TRIGGER_IPSET_V6,
    _build_ipset_name,
    get_ipset_members,
    sync_dnsmasq_ipsets,
)
from .models import (
    ConditionalActivation,
    ConditionalRule,
    ConditionalRuleCreate,
    ConditionalRuleMode,
    ConditionalRuleStatus,
    ConditionalRuleUpdate,
)
from .rpz_generator import DEFAULT_RPZ_DIR, RPZGenerator
from .unbound_utils import atomic_write as _atomic_write
from .unbound_utils import finish_task, flush_unbound_domains, reload_unbound

_audit_silent_logger = get_module_logger(__name__)

_CONTROL_CHARS_RE = _re.compile(r"[\x00-\x1f\x7f]")
_SAFE_RPZ_NAME_RE = _re.compile(r"[A-Za-z0-9_-]{1,128}")
_TRIGGERED_RPZ_SECTION_RE = _re.compile(
    r"^# Triggered: [^\n]*\nrpz:\n"
    r'    name: "(conditional_[A-Za-z0-9_-]+)\.rpz"\n'
    r'    zonefile: "[^"\n]+"\n'
    r"    rpz-log: yes\n"
    r'    rpz-log-name: "gadnet-conditional-[A-Za-z0-9_-]+"\n'
    r'(?:    tags: "[^"\n]+"\n)?\n?',
    _re.MULTILINE,
)
_TRIGGERED_RPZ_FILE_RE = _re.compile(
    r"conditional_[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}_[A-Za-z0-9_-]+\.rpz"
)
_UNBOUND_INCLUDE_RE = _re.compile(r"^\s*include(?:-toplevel)?\s*:\s*(.*)$")
_UNBOUND_ZONEFILE_RE = _re.compile(r'^\s*zonefile\s*:\s*(?:"([^"]+)"|([^\s#]+))')
_QUERY_LOG_TAIL_BYTES = 4096
_RPZ_CLEANUP_BATCH = 8


def _comment_text(value: object) -> str:
    return _CONTROL_CHARS_RE.sub(" ", str(value or ""))


def _unsafe_rpz_name(rpz_name: str) -> bool:
    if _SAFE_RPZ_NAME_RE.fullmatch(rpz_name):
        return False
    get_module_logger(__name__).warning(
        "Skipping conditional RPZ zone with an unsafe name: %r", rpz_name
    )
    return True


def _scoped(rule: ConditionalRule) -> bool:
    return bool(rule.zone_ids or rule.device_ids or rule.usernames)


def _activation_rpz_name(activation: ConditionalActivation) -> str:
    owner = activation.subject or activation.zone_id
    return f"conditional_{activation.rule_id}_{owner}"


CONDITIONAL_RULE_PREFIX = "dns:conditional:rule:"
CONDITIONAL_ACTIVATION_PREFIX = "dns:conditional:activation:"
CONDITIONAL_LOG_PREFIX = "dns:conditional:log"
_DEACTIVATION_TTL_SECONDS = 24 * 60 * 60

MAX_CONDITIONAL_RULES = 100

CONDITIONAL_TRIGGER_THROTTLE_SECONDS = 10
CONDITIONAL_TRIGGER_THROTTLE_PREFIX = "dns:cond:throttle:"


def _activation_ttl(rule: ConditionalRule) -> int:
    return max(60, rule.timeout_minutes * 60 + 300)


MAX_ACTIVE_TIMERS = 1024

CONDITIONAL_RPZ_CONF = "/etc/unbound/conf.d/rpz-conditional.conf"

PRESET_TEMPLATES = {
    "banking_protection": {
        "name": "Banking Protection",
        "description": "Blocks remote desktop and screen sharing tools when banking sites are visited. Protects against phone scams where attackers convince victims to install remote access software.",
        "trigger_domains": [
            "mbank.pl",
            "ing.pl",
            "ipko.pl",
            "pekao24.pl",
            "millenet.pl",
            "santander.pl",
            "bnpparibas.pl",
            "credit-agricole.pl",
            "aliorbank.pl",
            "nestbank.pl",
            "bosbank.pl",
            "pocztowy.pl",
            "toyota-fs.pl",
            "getinbank.pl",
            "online.citibank.pl",
            "ideabank.pl",
            "login.bph.pl",
            "deutsche-bank.pl",
            "raiffeisenpolbank.com",
            "banki.pl",
            "bankier.pl",
        ],
        "blocked_domains": [
            "teamviewer.com",
            "anydesk.com",
            "rustdesk.com",
            "getscreen.me",
            "supremocontrol.com",
            "remotepc.com",
            "splashtop.com",
            "connectwise.com",
            "logmein.com",
            "gotomypc.com",
            "bomgar.com",
            "zoho.com",
            "atera.com",
            "screenconnect.com",
            "ultraviewer.net",
            "parsec.app",
            "chrome-remote-desktop.google.com",
        ],
        "timeout_minutes": 30,
    },
    "investment_protection": {
        "name": "Investment Protection",
        "description": "Blocks remote desktop tools when cryptocurrency and investment platforms are accessed. Prevents social engineering attacks targeting crypto investors.",
        "trigger_domains": [
            "binance.com",
            "coinbase.com",
            "kraken.com",
            "bybit.com",
            "bitfinex.com",
            "kucoin.com",
            "okx.com",
            "gate.io",
            "crypto.com",
            "etoro.com",
            "xtb.com",
            "plus500.com",
            "exante.eu",
            "degiro.com",
            "revolut.com",
            "trading212.com",
            "interactive-brokers.com",
        ],
        "blocked_domains": [
            "teamviewer.com",
            "anydesk.com",
            "rustdesk.com",
            "getscreen.me",
            "supremocontrol.com",
            "remotepc.com",
            "splashtop.com",
            "connectwise.com",
            "logmein.com",
            "gotomypc.com",
            "ultraviewer.net",
            "parsec.app",
        ],
        "timeout_minutes": 30,
    },
}


async def _acquire_trigger_window(throttle_key: str) -> bool:
    try:
        client = db.redis_backend.client
        return bool(
            await client.set(
                throttle_key,
                "1",
                ex=CONDITIONAL_TRIGGER_THROTTLE_SECONDS,
                nx=True,
            )
        )
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "Suppressed exception (F-DNS.2.3 throttle best-effort)",
            exc_info=_audit_exc,
        )
        return True


class ConditionalBlockManager:

    def __init__(self):
        self._initialized = False
        self._subjects = SubjectResolver()
        self._lock = asyncio.Lock()
        self._conditional_include_lock = asyncio.Lock()
        self._active_timers: dict[str, asyncio.Task] = {}
        self._reconcile_task: asyncio.Task | None = None
        self._reconcile_rpz_pending = False
        self._rpz_generator = RPZGenerator(DEFAULT_RPZ_DIR)
        self._lock_holder: str | None = None
        self._last_activation_step: str | None = None
        self._read_only = False

    def _enforcement_deferred(self, what: str) -> bool:
        if self._read_only:
            get_module_logger(__name__).debug(
                "Enforcement deferred to gadnet-enforcer: %s", what
            )
            return True
        return False

    async def initialize(self, redis_client=None, read_only: bool = False) -> None:
        if self._initialized:
            return
        self._initialized = True
        self._read_only = read_only

        if read_only:
            get_module_logger(__name__).info(
                "ConditionalBlockManager initialized (read-only — enforcement "
                "owned by gadnet-enforcer)"
            )
            return

        await self._purge_stale_default_activations()

        wrote_config = False
        log_queries_reloaded = False
        try:
            await self._apply_always_rules()
            await self._regenerate_conditional_config()
            wrote_config = True

            now = datetime.now(UTC)
            activations = await self.get_activations()
            for a in activations:
                if a.status == ConditionalRuleStatus.ACTIVE and a.expires_at > now:
                    remaining = int((a.expires_at - now).total_seconds())
                    self._schedule_timeout(a.activation_id, remaining)

            rules = await self.get_rules()
            live = any(a.status == ConditionalRuleStatus.ACTIVE for a in activations)
            if live or any(r.enabled and _scoped(r) for r in rules):
                if not await self._sync_tags_config():
                    return
                await self._regenerate_conditional_config(require_valid=True)

            if any(
                r.enabled and r.mode == ConditionalRuleMode.TRIGGERED for r in rules
            ):
                log_queries_reloaded = await self._ensure_log_queries_enabled()
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Failed to regenerate conditional config on startup: {e}"
            )

        if wrote_config and not log_queries_reloaded:
            self._reconcile_rpz_pending = True
            try:
                self._reconcile_rpz_pending = not await self._safe_reload_unbound()
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Initial Unbound reload after init failed (will retry "
                    f"on next schedule tick): {e}"
                )

        get_module_logger(__name__).info("ConditionalBlockManager initialized")

    async def _publish_resync(self) -> None:
        if not self._read_only:
            return
        from .enforcement_control import ACTION_RESYNC, publish_command

        await publish_command(ACTION_RESYNC)

    async def resync_enforcement(self) -> None:
        if self._read_only:
            get_module_logger(__name__).debug(
                "resync_enforcement ignored — this process is read-only"
            )
            return
        try:
            await self._apply_always_rules()
            await self._regenerate_conditional_config()
            rules = await self.get_rules()
            if any(r.enabled and _scoped(r) for r in rules) or (
                await self.get_active_activations()
            ):
                if not await self._sync_tags_config():
                    return
            if any(
                r.enabled and r.mode == ConditionalRuleMode.TRIGGERED for r in rules
            ):
                await self._ensure_log_queries_enabled()
            await self._safe_reload_unbound()
            get_module_logger(__name__).info(
                "Conditional enforcement resynced (%d rules)", len(rules)
            )
        except Exception as e:
            get_module_logger(__name__).error(
                "Conditional enforcement resync failed: %s", e, exc_info=True
            )

    def _ensure_initialized(self) -> None:
        if not self._initialized:
            raise RuntimeError("ConditionalBlockManager not initialized")

    @asynccontextmanager
    async def _held(self, holder: str):
        async with self._lock:
            self._lock_holder = holder
            try:
                yield
            finally:
                self._lock_holder = None

    async def create_rule(self, data: ConditionalRuleCreate) -> ConditionalRule:
        self._ensure_initialized()

        async with self._held("create_rule"):
            existing_rules = await self.get_rules()
            if len(existing_rules) >= MAX_CONDITIONAL_RULES:
                raise ValueError(
                    f"Maximum number of conditional rules ({MAX_CONDITIONAL_RULES}) reached. "
                    f"Delete existing rules before creating new ones."
                )

            now = datetime.now(UTC)
            for r in existing_rules:
                if (
                    r.name == data.name
                    and set(r.trigger_domains) == set(data.trigger_domains)
                    and set(r.blocked_domains) == set(data.blocked_domains)
                    and (now - r.created_at).total_seconds() < 10
                ):
                    raise ValueError(
                        f"Rule '{data.name}' was already created a moment ago."
                    )

            rule = ConditionalRule(
                rule_id=str(uuid.uuid4()),
                name=data.name,
                description=data.description,
                trigger_domains=data.trigger_domains,
                blocked_domains=data.blocked_domains,
                blocked_ports_tcp=data.blocked_ports_tcp,
                blocked_ports_udp=data.blocked_ports_udp,
                timeout_minutes=data.timeout_minutes,
                mode=data.mode,
                zone_ids=data.zone_ids,
                device_ids=data.device_ids,
                usernames=data.usernames,
                enabled=data.enabled,
                schedule=data.schedule,
            )

            key = f"{CONDITIONAL_RULE_PREFIX}{rule.rule_id}"
            await db.set(key, rule.model_dump(mode="json"))

            if rule.mode == ConditionalRuleMode.ALWAYS and rule.enabled:
                await self._apply_always_rule(rule)
                if not _scoped(rule) or await self._sync_tags_config_locked():
                    await self._regenerate_conditional_config(require_valid=True)
                    await self._safe_reload_unbound()

            if rule.mode == ConditionalRuleMode.TRIGGERED and rule.enabled:
                await self._ensure_log_queries_enabled()

            await self._publish_resync()
            get_module_logger(__name__).info(
                f"Created conditional rule: {rule.name} ({rule.rule_id})"
            )
            return rule

    async def get_rule(self, rule_id: str) -> ConditionalRule | None:
        self._ensure_initialized()

        key = f"{CONDITIONAL_RULE_PREFIX}{rule_id}"
        data = await db.get(key)
        if data and isinstance(data, dict):
            return ConditionalRule.model_validate(data)
        return None

    async def get_rules(
        self, *, require_complete: bool = False, primary_only: bool = False
    ) -> list[ConditionalRule]:
        if not require_complete:
            self._ensure_initialized()

        rules = await scan_and_load(
            f"{CONDITIONAL_RULE_PREFIX}*",
            ConditionalRule,
            log_label="conditional rule",
            require_complete=require_complete or primary_only,
            primary_only=primary_only,
            scan_count=500,
        )
        return sorted(rules, key=lambda r: r.created_at, reverse=True)

    async def update_rule(
        self, rule_id: str, data: ConditionalRuleUpdate
    ) -> ConditionalRule | None:
        self._ensure_initialized()

        rule = await self.get_rule(rule_id)
        if not rule:
            return None

        old_mode = rule.mode
        old_enabled = rule.enabled
        old_zone_ids = set(rule.zone_ids or [])
        old_device_ids = set(rule.device_ids or [])
        old_usernames = set(rule.usernames)

        update_data = data.model_dump(exclude_unset=True)
        for field, value in update_data.items():
            setattr(rule, field, value)
        rule.updated_at = datetime.now(UTC)

        overlap = set(rule.trigger_domains) & set(rule.blocked_domains)
        if overlap:
            raise ValueError(
                f"Update would create overlap between trigger and blocked domains: "
                f"{', '.join(sorted(overlap))}"
            )

        key = f"{CONDITIONAL_RULE_PREFIX}{rule.rule_id}"
        await db.set(key, rule.model_dump(mode="json"))

        scope_changed = (
            set(rule.zone_ids or []) != old_zone_ids
            or set(rule.device_ids or []) != old_device_ids
            or set(rule.usernames) != old_usernames
        )

        if scope_changed or (old_enabled and not rule.enabled):
            for activation in await self.get_active_activations():
                if activation.rule_id == rule.rule_id and not still_in_scope(
                    rule, activation
                ):
                    await self.deactivate(activation.activation_id)

        needs_rpz_update = (
            rule.mode != old_mode
            or rule.enabled != old_enabled
            or (
                rule.mode == ConditionalRuleMode.ALWAYS
                and "blocked_domains" in update_data
            )
        )
        if needs_rpz_update or scope_changed:
            if needs_rpz_update:
                if rule.mode == ConditionalRuleMode.ALWAYS and rule.enabled:
                    await self._apply_always_rule(rule)
                else:
                    await self._remove_always_rpz(rule.rule_id)
            scoped = bool(rule.enabled and _scoped(rule))
            if not scoped or await self._sync_tags_config():
                await self._regenerate_conditional_config(require_valid=True)
                if (
                    scoped
                    or not (scope_changed or _scoped(rule))
                    or await self._sync_tags_config()
                ):
                    await self._safe_reload_unbound()

        await self._publish_resync()
        get_module_logger(__name__).info(
            f"Updated conditional rule: {rule.name} ({rule.rule_id})"
        )
        return rule

    async def delete_rule(self, rule_id: str) -> bool:
        self._ensure_initialized()

        rule = await self.get_rule(rule_id)
        if not rule:
            return False

        activations = await self.get_activations()
        for activation in activations:
            if (
                activation.rule_id == rule_id
                and activation.status == ConditionalRuleStatus.ACTIVE
            ):
                await self.deactivate(activation.activation_id)

        if rule.mode == ConditionalRuleMode.ALWAYS:
            await self._remove_always_rpz(rule_id)

        key = f"{CONDITIONAL_RULE_PREFIX}{rule_id}"
        await db.delete(key)

        await self._regenerate_conditional_config()
        if not _scoped(rule) or await self._sync_tags_config():
            await self._safe_reload_unbound()

        await self._publish_resync()
        get_module_logger(__name__).info(
            f"Deleted conditional rule: {rule.name} ({rule_id})"
        )
        return True

    def get_presets(self) -> list[dict]:
        presets = []
        for preset_id, template in PRESET_TEMPLATES.items():
            presets.append(
                {
                    "preset_id": preset_id,
                    "name": template["name"],
                    "description": template["description"],
                    "trigger_count": len(template["trigger_domains"]),
                    "blocked_count": len(template["blocked_domains"]),
                    "timeout_minutes": template["timeout_minutes"],
                    "trigger_domains": template["trigger_domains"],
                    "blocked_domains": template["blocked_domains"],
                }
            )
        return presets

    async def create_from_preset(
        self,
        preset_name: str,
        *,
        usernames: list[str] | None = None,
        device_ids: list[str] | None = None,
    ) -> ConditionalRule | None:
        template = PRESET_TEMPLATES.get(preset_name)
        if not template:
            return None

        data = ConditionalRuleCreate(
            name=template["name"],
            description=template["description"],
            trigger_domains=template["trigger_domains"],
            blocked_domains=template["blocked_domains"],
            timeout_minutes=template["timeout_minutes"],
            usernames=usernames or [],
            device_ids=device_ids or [],
            enabled=True,
        )
        return await self.create_rule(data)

    async def activate_rule(
        self,
        rule_id: str,
        zone_id: str,
        source_ip: str,
        trigger_domain: str,
    ) -> ConditionalActivation | None:
        self._ensure_initialized()

        if self._read_only:
            from .enforcement_control import ACTION_ACTIVATE, publish_command

            await publish_command(
                ACTION_ACTIVATE,
                rule_id=rule_id,
                zone_id=zone_id,
                source_ip=source_ip,
                trigger_domain=trigger_domain,
            )
            return await self._await_remote_activation(rule_id, zone_id, source_ip)

        cfg = DNSConfig()
        started = _monotonic()

        try:
            async with asyncio.timeout(cfg.DNS_COND_ACTIVATION_TIMEOUT_SEC):
                return await self._activate_rule_guarded(
                    rule_id, zone_id, source_ip, trigger_domain, cfg
                )
        except TimeoutError:
            get_module_logger(__name__).error(
                "Conditional activation for rule %s (trigger %s, src %s) exceeded "
                "%.0fs after %.1fs — blocking NOT in effect; last step reached: %s",
                rule_id,
                trigger_domain,
                source_ip,
                cfg.DNS_COND_ACTIVATION_TIMEOUT_SEC,
                _monotonic() - started,
                self._last_activation_step or "lock_wait",
            )
            await self._audit_activation_failure(
                rule_id,
                zone_id,
                source_ip,
                trigger_domain,
                reason="timeout",
                step=self._last_activation_step or "lock_wait",
                elapsed_sec=_monotonic() - started,
            )
            return None

    async def _activate_rule_guarded(
        self,
        rule_id: str,
        zone_id: str,
        source_ip: str,
        trigger_domain: str,
        cfg: DNSConfig,
    ) -> ConditionalActivation | None:
        rule = await self.get_rule(rule_id)
        if not rule:
            get_module_logger(__name__).warning(
                "Conditional activation aborted: rule %s no longer exists "
                "(trigger %s from %s)",
                rule_id,
                trigger_domain,
                source_ip,
            )
            return None
        if not rule.enabled:
            get_module_logger(__name__).warning(
                "Conditional activation aborted: rule '%s' is disabled "
                "(trigger %s from %s)",
                rule.name,
                trigger_domain,
                source_ip,
            )
            return None

        subject = await self._activation_subject(rule, zone_id, source_ip)
        if subject is None:
            get_module_logger(__name__).warning(
                "Conditional activation aborted: rule '%s' does not cover %s "
                "(trigger %s)",
                rule.name,
                source_ip,
                trigger_domain,
            )
            return None

        self._last_activation_step = "lock_wait"
        try:
            await asyncio.wait_for(
                self._lock.acquire(), timeout=cfg.DNS_COND_LOCK_WAIT_SEC
            )
        except TimeoutError:
            get_module_logger(__name__).error(
                "Conditional activation for rule '%s' gave up waiting %.0fs for the "
                "manager lock (held by: %s) — blocking NOT in effect",
                rule.name,
                cfg.DNS_COND_LOCK_WAIT_SEC,
                self._lock_holder or "unknown",
            )
            await self._audit_activation_failure(
                rule_id,
                zone_id,
                source_ip,
                trigger_domain,
                reason="lock_timeout",
                step="lock_wait",
                elapsed_sec=cfg.DNS_COND_LOCK_WAIT_SEC,
            )
            return None

        self._lock_holder = f"activate_rule:{rule.name}"
        try:
            return await self._activate_rule_locked(
                rule, zone_id, source_ip, trigger_domain, cfg, subject
            )
        finally:
            self._lock_holder = None
            self._lock.release()

    async def _activate_rule_locked(
        self,
        rule: ConditionalRule,
        zone_id: str,
        source_ip: str,
        trigger_domain: str,
        cfg: DNSConfig,
        subject: Subject,
    ) -> ConditionalActivation | None:
        step_started = _monotonic()
        dns_loaded = False

        def _step(name: str) -> None:
            nonlocal step_started, dns_loaded
            if name in ("tags_synced", "unbound_reloaded"):
                dns_loaded = True
            elapsed_ms = int((_monotonic() - step_started) * 1000)
            get_module_logger(__name__).info(
                "conditional activation [%s] %s (+%dms)", rule.name, name, elapsed_ms
            )
            self._last_activation_step = name
            step_started = _monotonic()

        try:
            existing = await self._find_active_activation(
                rule.rule_id, subject.key, include_deactivating=True
            )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Could not verify ownership of conditional rule %s: %s",
                rule.rule_id,
                exc,
            )
            return None
        if existing:
            if (
                existing.status == ConditionalRuleStatus.DEACTIVATING
                or existing.expires_at <= datetime.now(UTC)
            ):
                return None
            get_module_logger(__name__).info(
                "Conditional rule '%s' already active for %s "
                "(activation %s) — reusing it",
                rule.name,
                subject.key,
                existing.activation_id,
            )
            return existing

        if await self._activation_timer_capacity_exhausted(rule, source_ip):
            return None

        activation = await self._new_activation(
            rule, zone_id, source_ip, trigger_domain, subject
        )
        confirmed = False
        attempted_write = False
        try:
            if not await self._prepare_activation_dns(rule, activation, _step):
                return None
            if not await self._install_activation_rules(rule, activation, cfg, _step):
                return None
            attempted_write = True
            confirmed = await finish_task(
                asyncio.create_task(self._write_activation_record(rule, activation))
            )
            if not confirmed:
                get_module_logger(__name__).error(
                    "Activation %s was not confirmed in Redis", activation.activation_id
                )
                return None
            _step("activation_stored")
            self._schedule_timeout(activation.activation_id, rule.timeout_minutes * 60)
        finally:
            if not confirmed:
                await finish_task(
                    asyncio.create_task(
                        self._rollback_unconfirmed_activation(
                            activation,
                            delete_record=attempted_write,
                            reload_dns=dns_loaded,
                        )
                    )
                )

        await self._log_event(activation, "activated")
        get_module_logger(__name__).info(
            "Activated conditional rule '%s' for %s (%d address(es), zone '%s')",
            rule.name,
            subject.key,
            len(subject.addresses),
            zone_id,
        )
        return activation

    async def _activation_subject(
        self, rule: ConditionalRule, zone_id: str, source_ip: str
    ) -> Subject | None:
        if source_ip != "manual":
            if not self._is_usable_fallback_source(source_ip):
                return None
            device_id = (
                await self._resolve_device_id(source_ip, zone_id)
                if rule.device_ids
                else None
            )
            return await self._subjects.for_rule(rule, source_ip, device_id)

        if rule.usernames or rule.device_ids:
            found = await self._subjects.scope_addresses(
                rule, await self._assignment_addresses(rule.device_ids)
            )
            key = "manual"
        else:
            zone_ids = rule.zone_ids or [zone_id]
            found = set(await self._zone_cidrs(zone_ids))
            key = f"manual-{zone_id}"
        if not found:
            return None
        return Subject(key=key, addresses=tuple(sorted(found)))

    async def _new_activation(
        self,
        rule: ConditionalRule,
        zone_id: str,
        source_ip: str,
        trigger_domain: str,
        subject: Subject,
    ) -> ConditionalActivation:
        now = datetime.now(UTC)
        expires_at = now + timedelta(minutes=rule.timeout_minutes)

        device_id = await self._resolve_device_id(source_ip, zone_id)

        return ConditionalActivation(
            activation_id=str(uuid.uuid4()),
            rule_id=rule.rule_id,
            rule_name=rule.name,
            zone_id=zone_id,
            device_id=device_id,
            source_ip=source_ip,
            subject=subject.key,
            username=subject.username,
            device_mac=subject.device_mac,
            source_addresses=list(subject.addresses),
            trigger_domain=trigger_domain,
            activated_at=now,
            expires_at=expires_at,
            status=ConditionalRuleStatus.ACTIVE,
        )

    async def _prepare_activation_dns(
        self,
        rule: ConditionalRule,
        activation: ConditionalActivation,
        step: Callable[[str], None],
    ) -> bool:
        if not await self._sync_tags_config_locked(pending=activation):
            return False
        step("tags_synced")
        if not await self._generate_conditional_rpz(rule, activation):
            return False
        step("rpz_written")
        if not await self._safe_reload_unbound():
            return False
        step("unbound_reloaded")
        return True

    async def _install_activation_rules(
        self,
        rule: ConditionalRule,
        activation: ConditionalActivation,
        cfg: DNSConfig,
        step: Callable[[str], None],
    ) -> bool:
        if cfg.DNS_COND_L3_ENFORCEMENT_ENABLED and rule.blocked_domains:
            try:
                ipset_v4 = _build_ipset_name(rule.rule_id, is_v6=False)
                ipset_v6 = _build_ipset_name(rule.rule_id, is_v6=True)

                blocked_ips_v4 = await get_ipset_members(ipset_v4)
                blocked_ips_v6 = await get_ipset_members(ipset_v6)

                src_v4, src_v6 = self._compute_source_cidrs(activation)

                activation.iptables_chain = build_chain_name(
                    cfg.DNS_COND_IPTABLES_CHAIN_PREFIX, activation.activation_id
                )
                chain_name = await install_block_chain(
                    activation.activation_id,
                    cfg.DNS_COND_IPTABLES_CHAIN_PREFIX,
                    src_v4,
                    src_v6,
                    ipset_v4,
                    ipset_v6,
                )
            except Exception as e:
                get_module_logger(__name__).error(
                    "L3 enforcement failed for rule '%s' — "
                    "rolling back RPZ; activation NOT stored: %s",
                    rule.name,
                    e,
                )
                return False

            activation.iptables_chain = chain_name
            activation.blocked_ips_v4 = blocked_ips_v4
            activation.blocked_ips_v6 = blocked_ips_v6
            step("l3_chain_installed")

            if cfg.DNS_COND_FLUSH_UNBOUND_CACHE:
                try:
                    await flush_unbound_domains(rule.blocked_domains)
                except Exception as e:
                    get_module_logger(__name__).warning(
                        "unbound msg-cache flush failed (RPZ + L3 still "
                        "active, block effective for new queries): %s",
                        e,
                    )

            if cfg.DNS_COND_FLUSH_CONNTRACK and chain_name:
                try:
                    await flush_conntrack(
                        src_v4, src_v6, blocked_ips_v4, blocked_ips_v6
                    )
                except Exception as e:
                    get_module_logger(__name__).warning(
                        "conntrack flush failed (DROP chain still "
                        "active, new flows blocked): %s",
                        e,
                    )

        if cfg.DNS_COND_L3_ENFORCEMENT_ENABLED and (
            rule.blocked_ports_tcp or rule.blocked_ports_udp
        ):
            try:
                activation.iptables_port_chain = build_chain_name(
                    cfg.DNS_COND_PORT_CHAIN_PREFIX, activation.activation_id
                )
                port_chain = await install_port_block(
                    activation.activation_id,
                    cfg.DNS_COND_PORT_CHAIN_PREFIX,
                    activation_addresses(activation),
                    rule.blocked_ports_tcp,
                    rule.blocked_ports_udp,
                )
                activation.iptables_port_chain = port_chain
            except Exception as e:
                activation.iptables_port_chain = None
                get_module_logger(__name__).warning(
                    "F-FRAUD-PORTS: port-block install for rule '%s' failed "
                    "(domain block still active): %s",
                    rule.name,
                    e,
                )

        return True

    @staticmethod
    async def _write_activation_record(
        rule: ConditionalRule, activation: ConditionalActivation
    ) -> bool:
        key = f"{CONDITIONAL_ACTIVATION_PREFIX}{activation.activation_id}"
        value = activation.model_dump(mode="json")
        try:
            if await db.set(key, value, expire=_activation_ttl(rule)) is not True:
                return False
            return await db.mget_primary([key]) == [value]
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Could not confirm conditional activation %s: %s",
                activation.activation_id,
                exc,
            )
            return False

    async def _rollback_unconfirmed_activation(
        self,
        activation: ConditionalActivation,
        *,
        delete_record: bool,
        reload_dns: bool,
    ) -> None:
        logger = get_module_logger(__name__)
        if delete_record:
            key = f"{CONDITIONAL_ACTIVATION_PREFIX}{activation.activation_id}"
            try:
                if await db.delete_confirmed(key) is not True:
                    logger.error(
                        "Could not confirm deletion of incomplete activation %s",
                        activation.activation_id,
                    )
            except Exception as exc:
                logger.error(
                    "Could not delete incomplete activation %s: %s",
                    activation.activation_id,
                    exc,
                )

        for chain, remove in (
            (activation.iptables_port_chain, remove_port_block),
            (activation.iptables_chain, remove_block_chain),
        ):
            if chain:
                try:
                    if not await remove(chain):
                        logger.error(
                            "Could not remove incomplete activation chain %s", chain
                        )
                except Exception as exc:
                    logger.error(
                        "Could not remove incomplete activation chain %s: %s",
                        chain,
                        exc,
                    )
        try:
            if await self._remove_conditional_rpz(activation) and reload_dns:
                if not await self._safe_reload_unbound():
                    logger.error(
                        "Could not reload DNS after incomplete activation %s",
                        activation.activation_id,
                    )
        except Exception as exc:
            logger.error(
                "Could not restore DNS after incomplete activation %s: %s",
                activation.activation_id,
                exc,
            )

    @property
    def enforcement_is_remote(self) -> bool:
        return self._read_only

    async def _await_remote_activation(
        self, rule_id: str, zone_id: str, source_ip: str
    ) -> ConditionalActivation | None:
        cfg = DNSConfig()
        deadline = _monotonic() + cfg.DNS_COND_REMOTE_CONFIRM_SEC
        while _monotonic() < deadline:
            await asyncio.sleep(0.25)
            for row in await self.get_active_activations():
                if row.rule_id == rule_id and (
                    row.zone_id == zone_id and row.source_ip == source_ip
                    if source_ip == "manual"
                    else source_ip in activation_addresses(row)
                ):
                    return row
        get_module_logger(__name__).warning(
            "Enforcer did not confirm activation of rule %s (zone %s) within "
            "%.1fs — it may still complete; check gadnet-enforcer logs",
            rule_id,
            zone_id,
            cfg.DNS_COND_REMOTE_CONFIRM_SEC,
        )
        return None

    async def _audit_activation_failure(
        self,
        rule_id: str,
        zone_id: str,
        source_ip: str,
        trigger_domain: str,
        *,
        reason: str,
        step: str,
        elapsed_sec: float,
    ) -> None:
        try:
            await audit_logger.log_security_event(
                event_type="dns_conditional_activation_failed",
                username="system",
                ip_address=source_ip,
                details={
                    "rule_id": rule_id,
                    "zone_id": zone_id,
                    "trigger_domain": trigger_domain,
                    "reason": reason,
                    "step": step,
                    "elapsed_sec": round(elapsed_sec, 1),
                    "consequence": "conditional blocking NOT in effect",
                },
                severity="high",
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (activation-failure audit best-effort)",
                exc_info=_audit_exc,
            )

    async def deactivate(
        self, activation_id: str, *, due_at: datetime | None = None
    ) -> bool:
        self._ensure_initialized()

        if self._read_only:
            from .enforcement_control import request_deactivation

            await request_deactivation(
                activation_id, timeout=DNSConfig().DNS_COND_REMOTE_CONFIRM_SEC
            )
            return True

        key = f"{CONDITIONAL_ACTIVATION_PREFIX}{activation_id}"
        async with self._held("deactivate"):
            try:
                records = await db.mget_primary([key])
                if len(records) != 1:
                    return False
                previous = records[0]
                if previous is None:
                    return await self._deactivate_orphan(activation_id)

                activation = ConditionalActivation.model_validate(previous)
                if activation.status != ConditionalRuleStatus.DEACTIVATING:
                    if due_at is not None and (
                        activation.status != ConditionalRuleStatus.ACTIVE
                        or activation.expires_at > due_at
                    ):
                        return False
                    updated = {
                        **previous,
                        "status": ConditionalRuleStatus.DEACTIVATING.value,
                    }
                    marked = await finish_task(
                        asyncio.create_task(
                            db.replace_matching_primary(
                                key, previous, updated, expire=_DEACTIVATION_TTL_SECONDS
                            )
                        )
                    )
                    if not marked:
                        get_module_logger(__name__).warning(
                            "Could not mark conditional activation %s for cleanup",
                            activation_id,
                        )
                        return False

                self._cancel_timeout(activation_id)
                return await finish_task(
                    asyncio.create_task(self._complete_deactivation(activation, key))
                )
            except Exception as exc:
                get_module_logger(__name__).error(
                    "Could not deactivate conditional activation %s: %s",
                    activation_id,
                    exc,
                )
                return False

    async def _deactivate_orphan(self, activation_id: str) -> bool:
        cfg = DNSConfig()
        block_prefix = cfg.DNS_COND_IPTABLES_CHAIN_PREFIX
        port_prefix = cfg.DNS_COND_PORT_CHAIN_PREFIX
        block_chain = build_chain_name(block_prefix, activation_id)
        port_chain = build_chain_name(port_prefix, activation_id)
        installed = await list_installed_chains((block_prefix, port_prefix))
        targets = installed & {block_chain, port_chain}
        if not targets:
            return False

        removed = True
        for chain in sorted(targets):
            remove = remove_port_block if chain == port_chain else remove_block_chain
            if not await remove(chain):
                removed = False
        if not removed:
            return False

        await self._regenerate_conditional_config(require_valid=True)
        return await self._safe_reload_unbound()

    async def _complete_deactivation(
        self, activation: ConditionalActivation, key: str
    ) -> bool:
        logger = get_module_logger(__name__)
        chains_removed = True
        for chain, remove in (
            (activation.iptables_chain, remove_block_chain),
            (activation.iptables_port_chain, remove_port_block),
        ):
            if chain:
                try:
                    if not await remove(chain):
                        raise RuntimeError("chain removal was not confirmed")
                except Exception as exc:
                    logger.warning(
                        "Conditional chain %s remains pending: %s", chain, exc
                    )
                    chains_removed = False

        if not await self._remove_conditional_rpz(activation):
            return False
        rule = await self.get_rule(activation.rule_id)
        if rule and not await self._sync_tags_config_locked():
            return False
        if not await self._safe_reload_unbound() or not chains_removed:
            return False
        if await db.delete_confirmed(key, file_first=True) is not True:
            logger.warning(
                "Deletion of conditional activation %s remains pending",
                activation.activation_id,
            )
            return False

        activation.status = ConditionalRuleStatus.EXPIRED
        try:
            await self._log_event(activation, "deactivated")
        except Exception as exc:
            logger.warning(
                "Could not audit deactivation of %s: %s", activation.activation_id, exc
            )
        logger.info(
            "Deactivated conditional rule '%s' for zone '%s'",
            activation.rule_name,
            activation.zone_id,
        )
        return True

    async def extend_timeout(self, activation_id: str) -> ConditionalActivation | None:
        self._ensure_initialized()
        if self._read_only:
            return None
        key = f"{CONDITIONAL_ACTIVATION_PREFIX}{activation_id}"

        async with self._held("extend_timeout"):
            try:
                records = await db.mget_primary([key])
                if len(records) != 1 or not isinstance(records[0], dict):
                    return None
                previous = records[0]
                activation = ConditionalActivation.model_validate(previous)
                if activation.status != ConditionalRuleStatus.ACTIVE:
                    return None
                now = datetime.now(UTC)
                if (
                    activation.expires_at <= now
                    and self._active_timers.get(activation_id)
                    is not asyncio.current_task()
                ):
                    return None
                rule = await self.get_rule(activation.rule_id)
                if not rule or not rule.enabled:
                    return None
            except Exception as exc:
                get_module_logger(__name__).warning(
                    "Could not read conditional activation %s for renewal: %s",
                    activation_id,
                    exc,
                )
                return None

            activation.expires_at = datetime.now(UTC) + timedelta(
                minutes=rule.timeout_minutes
            )
            updated = {
                **previous,
                "expires_at": activation.model_dump(mode="json")["expires_at"],
            }
            write = asyncio.create_task(
                db.replace_matching_primary(
                    key, previous, updated, expire=_activation_ttl(rule)
                )
            )
            try:
                return activation if await finish_task(write) else None
            except Exception as exc:
                get_module_logger(__name__).warning(
                    "Could not renew conditional activation %s: %s", activation_id, exc
                )
                return None
            finally:
                if (
                    write.done()
                    and not write.cancelled()
                    and write.exception() is None
                    and write.result() is True
                ):
                    remaining = ceil(
                        (activation.expires_at - datetime.now(UTC)).total_seconds()
                    )
                    self._schedule_timeout(activation_id, max(0, remaining))

    async def check_trigger(self, domain: str, source_ip: str) -> None:
        self._ensure_initialized()
        domain = domain.lower().strip(".")
        candidates = [
            rule
            for rule in await self.get_rules()
            if self._trigger_matches(rule, domain)
        ]
        if not candidates:
            return

        source_ip = host_address(source_ip) or source_ip
        if not self._is_usable_fallback_source(source_ip):
            return
        zone_id = await self._resolve_zone(source_ip) or "default"
        covered = await self._trigger_rules_for_source(
            candidates, zone_id, source_ip, domain
        )
        if not covered:
            return

        active = {
            (row.rule_id, row.subject): row
            for row in await self.get_active_activations()
        }
        for rule, subject in covered:
            existing = active.get((rule.rule_id, subject.key))
            if existing is None or existing.expires_at <= datetime.now(UTC):
                await self._activate_trigger(rule, zone_id, source_ip, domain)
            elif self._outgrown(existing, subject, source_ip):
                if await _acquire_trigger_window(
                    f"{CONDITIONAL_TRIGGER_THROTTLE_PREFIX}grow:"
                    f"{rule.rule_id}:{subject.key}"
                ) and await self.deactivate(existing.activation_id):
                    await self.activate_rule(rule.rule_id, zone_id, source_ip, domain)
            else:
                get_module_logger(__name__).debug(
                    "Conditional trigger '%s' matched rule '%s' — already active "
                    "for %s, extending timeout",
                    domain,
                    rule.name,
                    subject.key,
                )
                await self.extend_timeout(existing.activation_id)

    @staticmethod
    def _outgrown(
        activation: ConditionalActivation, subject: Subject, source_ip: str
    ) -> bool:
        missing = set(subject.addresses) - set(activation.source_addresses)
        return any(ip == source_ip or ":" not in ip for ip in missing)

    def _trigger_matches(self, rule: ConditionalRule, domain: str) -> bool:
        if not rule.enabled or rule.mode == ConditionalRuleMode.ALWAYS:
            return False
        if not self._domain_matches(domain, rule.trigger_domains):
            return False
        if rule.schedule is None:
            return True
        try:
            return rule.schedule.is_active(datetime.now(UTC))
        except Exception as exc:
            _audit_silent_logger.debug(
                "Conditional trigger schedule check failed; applying eligible rule",
                exc_info=exc,
            )
            return True

    async def _trigger_rules_for_source(
        self,
        candidates: list[ConditionalRule],
        zone_id: str,
        source_ip: str,
        domain: str,
    ) -> list[tuple[ConditionalRule, Subject]]:
        zone_rules = []
        for rule in candidates:
            if rule.zone_ids and zone_id not in rule.zone_ids:
                get_module_logger(__name__).debug(
                    "Conditional trigger '%s' matched rule '%s' but zone '%s' "
                    "not in rule scope %s — skipped",
                    domain,
                    rule.name,
                    zone_id,
                    rule.zone_ids,
                )
            else:
                zone_rules.append(rule)

        device_id = None
        if any(rule.device_ids for rule in zone_rules):
            device_id = await self._resolve_device_id(source_ip, zone_id)

        covered = []
        for rule in zone_rules:
            subject = await self._subjects.for_rule(rule, source_ip, device_id)
            if subject is None:
                get_module_logger(__name__).debug(
                    "Conditional trigger '%s' matched rule '%s' but %s belongs to "
                    "no person or device it is switched on for — skipped",
                    domain,
                    rule.name,
                    source_ip,
                )
            else:
                covered.append((rule, subject))
        return covered

    async def _activate_trigger(
        self, rule: ConditionalRule, zone_id: str, source_ip: str, domain: str
    ) -> None:
        throttle_key = (
            f"{CONDITIONAL_TRIGGER_THROTTLE_PREFIX}{rule.rule_id}:{source_ip}"
        )
        if not await _acquire_trigger_window(throttle_key):
            get_module_logger(__name__).debug(
                "Conditional trigger '%s' matched rule '%s' but is within "
                "the %ss throttle window for %s — skipped",
                domain,
                rule.name,
                CONDITIONAL_TRIGGER_THROTTLE_SECONDS,
                source_ip,
            )
            return
        if await self._activation_timer_capacity_exhausted(rule, source_ip):
            return

        get_module_logger(__name__).info(
            "Conditional trigger '%s' matched rule '%s' (zone '%s', src %s) "
            "— activating block on %d domain(s)",
            domain,
            rule.name,
            zone_id,
            source_ip,
            len(rule.blocked_domains),
        )
        await self.activate_rule(rule.rule_id, zone_id, source_ip, domain)

    async def _activation_timer_capacity_exhausted(
        self, rule: ConditionalRule, source_ip: str
    ) -> bool:
        count = len(self._active_timers)
        if count < MAX_ACTIVE_TIMERS:
            return False

        get_module_logger(__name__).error(
            "Refusing new conditional activation — _active_timers "
            "at capacity (%d). Rule '%s' from %s dropped.",
            MAX_ACTIVE_TIMERS,
            rule.name,
            source_ip,
        )
        try:
            await audit_logger.log_security_event(
                event_type="dns_conditional_timer_capacity_exhausted",
                username="system",
                ip_address=source_ip,
                details={
                    "rule_id": rule.rule_id,
                    "rule_name": rule.name,
                    "active_timers": count,
                    "cap": MAX_ACTIVE_TIMERS,
                },
                severity="high",
            )
        except Exception as exc:
            _audit_silent_logger.debug(
                "Conditional timer capacity audit event failed", exc_info=exc
            )
        return True

    def _domain_matches(self, query: str, trigger_list: list[str]) -> bool:
        for trigger in trigger_list:
            trigger = trigger.lower().strip(".")
            if "." not in trigger:
                continue
            if query == trigger or query.endswith(f".{trigger}"):
                return True
        return False

    async def _resolve_zone(self, source_ip: str) -> str | None:
        try:
            from ..zones.manager import zone_manager

            return await zone_manager.get_zone_for_ip(source_ip)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
        return None

    async def _resolve_device_id(
        self, source_ip: str, zone_id: str | None = None
    ) -> str | None:
        try:
            from ..zones.manager import zone_manager

            if zone_id and zone_id != "default":
                zone_ids = [zone_id]
            else:
                zone_ids = [z.zone_id for z in await zone_manager.list_zones()]

            for zid in zone_ids:
                devices = await zone_manager.get_zone_devices(zid)
                live = await lease_addresses(devices)
                for device in devices:
                    device_ip = device_address(device, live)
                    if device_ip == source_ip:
                        return device.assignment_id
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Device-ID lookup failed for %s (zone %s): %s",
                source_ip,
                zone_id or "all",
                exc,
            )
        return None

    @staticmethod
    def _get_conditional_tag(rule_id: str) -> str:
        import re

        sanitized = re.sub(r"[^a-zA-Z0-9_]", "_", rule_id)
        if len(sanitized) > 16:
            sanitized = sanitized[:16]
        return f"cond_{sanitized}".lower()

    @staticmethod
    def _is_flat_mode() -> bool:
        from ...core.config import _get_system_value

        mode = _get_system_value("NETWORK_MODE", "auto")
        if mode == "flat":
            return True
        if mode == "vlan":
            return False
        from ..firewall import read_persisted_topology_verdict

        verdict = read_persisted_topology_verdict()
        if verdict in ("flat", "vlan"):
            return verdict == "flat"
        return os.path.exists("/sys/class/net/br-lan")

    async def get_tag_requirements(
        self, *, pending: ConditionalActivation | None = None
    ) -> tuple[dict[str, str], dict[str, list[str]]]:
        rules = [
            rule
            for rule in await self.get_rules(require_complete=True, primary_only=True)
            if rule.enabled
        ]
        active: dict[str, set[str]] = {}
        if any(r.mode == ConditionalRuleMode.TRIGGERED for r in rules):
            rows = await self.get_active_activations(
                require_complete=True, primary_only=True
            )
            for row in [*rows, pending] if pending else rows:
                active.setdefault(row.rule_id, set()).update(activation_addresses(row))

        tag_mapping: dict[str, str] = {}
        ip_tag_assignments: dict[str, list[str]] = {}
        for rule in rules:
            if rule.mode == ConditionalRuleMode.TRIGGERED:
                if rule.rule_id not in active:
                    continue
                scopes = active[rule.rule_id]
            elif _scoped(rule):
                scopes = await self._subjects.scope_addresses(
                    rule, await self._assignment_addresses(rule.device_ids)
                )
                scopes |= set(await self._zone_cidrs(rule.zone_ids, strict=True))
            else:
                continue
            tag = self._get_conditional_tag(rule.rule_id)
            tag_mapping[rule.rule_id] = tag
            for scope in sorted(scopes):
                ip_tag_assignments.setdefault(scope, []).append(tag)

        if pending and not (
            activation_addresses(pending)
            and any(rule.rule_id == pending.rule_id for rule in rules)
        ):
            raise ValueError("The pending conditional rule is unavailable")
        return tag_mapping, ip_tag_assignments

    @staticmethod
    async def _assignment_addresses(device_ids: list[str]) -> dict[str, set[str]]:
        wanted = set(device_ids)
        found: dict[str, set[str]] = {}
        if not wanted:
            return found
        from ..zones.manager import zone_manager

        for zone in await zone_manager.list_zones():
            devices = await zone_manager.get_zone_devices(zone.zone_id)
            live = await lease_addresses(devices)
            for device in devices:
                if device.assignment_id in wanted:
                    ip = device_address(device, live)
                    if ip:
                        found.setdefault(device.assignment_id, set()).add(ip)
        return found

    async def _zone_cidrs(
        self, zone_ids: list[str], *, strict: bool = False
    ) -> list[str]:
        if not zone_ids:
            return []
        from ..ipv6_policy import zone_sources
        from ..zones.manager import zone_manager

        zones = {zone.zone_id: zone for zone in await zone_manager.list_zones()}
        flat_mode = self._is_flat_mode()
        out: list[str] = []
        for zone_id in zone_ids:
            zone = zones.get(zone_id)
            if zone is None:
                continue
            if not flat_mode:
                if zone.subnet:
                    out.append(zone.subnet)
                out.extend(zone_sources(zone))
                continue
            start = getattr(zone, "flat_mode_ip_start", None)
            end = getattr(zone, "flat_mode_ip_end", None)
            if not (start and end):
                if strict:
                    raise ValueError(
                        f"Zone '{zone_id}' in flat mode is missing flat_mode_ip_start or flat_mode_ip_end"
                    )
                continue
            try:
                out.extend(
                    str(network)
                    for network in ipaddress.summarize_address_range(
                        ipaddress.ip_address(start), ipaddress.ip_address(end)
                    )
                )
            except ValueError:
                if strict:
                    raise
        return out

    @staticmethod
    def _compute_source_cidrs(
        activation: ConditionalActivation,
    ) -> tuple[list[str], list[str]]:
        networks = [
            ipaddress.ip_network(a, strict=False)
            for a in activation_addresses(activation)
        ]
        return (
            sorted({str(n) for n in networks if n.version == 4}),
            sorted({str(n) for n in networks if n.version == 6}),
        )

    @staticmethod
    def _is_usable_fallback_source(source_ip: str | None) -> bool:
        if not source_ip or source_ip == "manual":
            return False
        try:
            addr = ipaddress.ip_address(source_ip)
        except ValueError:
            return False
        if addr.is_loopback or addr.is_unspecified:
            return False
        try:
            from ...core.config import get_config

            router_ip = get_config().network.ROUTER_IP
            if source_ip == router_ip:
                return False
        except Exception:
            pass
        return True

    async def _purge_stale_default_activations(self) -> int:
        purged = 0
        try:
            activations = await scan_and_load(
                f"{CONDITIONAL_ACTIVATION_PREFIX}*",
                ConditionalActivation,
                log_label="stale default activation",
            )
            for a in activations:
                if (
                    a.zone_id == "default"
                    and a.status != ConditionalRuleStatus.DEACTIVATING
                ):
                    key = f"{CONDITIONAL_ACTIVATION_PREFIX}{a.activation_id}"
                    await db.delete(key)
                    purged += 1
            if purged:
                get_module_logger(__name__).warning(
                    "Purged %d stale conditional activation row(s) with "
                    "zone_id='default' sentinel (pre-2026-05-21 broken "
                    "zone resolution)",
                    purged,
                )
        except Exception as e:
            _audit_silent_logger.warning(
                "Stale-activation purge failed: %s", e, exc_info=True
            )
        return purged

    async def _find_active_activation(
        self, rule_id: str, subject: str, *, include_deactivating: bool = False
    ) -> ConditionalActivation | None:
        now = datetime.now(UTC)
        activations = await self.get_activations(primary_only=include_deactivating)
        for a in activations:
            if (
                a.rule_id == rule_id
                and a.subject == subject
                and (
                    (
                        a.status == ConditionalRuleStatus.ACTIVE
                        and (a.expires_at > now or include_deactivating)
                    )
                    or (
                        include_deactivating
                        and a.status == ConditionalRuleStatus.DEACTIVATING
                    )
                )
            ):
                return a
        return None

    async def get_activations(
        self, *, require_complete: bool = False, primary_only: bool = False
    ) -> list[ConditionalActivation]:
        if not require_complete:
            self._ensure_initialized()

        activations = await scan_and_load(
            f"{CONDITIONAL_ACTIVATION_PREFIX}*",
            ConditionalActivation,
            log_label="activation",
            require_complete=require_complete or primary_only,
            primary_only=primary_only,
        )
        return sorted(activations, key=lambda a: a.activated_at, reverse=True)

    async def get_active_activations(
        self, *, require_complete: bool = False, primary_only: bool = False
    ) -> list[ConditionalActivation]:
        all_activations = await self.get_activations(
            require_complete=require_complete, primary_only=primary_only
        )
        now = datetime.now(UTC)
        active = []
        for a in all_activations:
            if a.status == ConditionalRuleStatus.ACTIVE and a.expires_at > now:
                active.append(a)
        return active

    async def _get_activation(self, activation_id: str) -> ConditionalActivation | None:
        key = f"{CONDITIONAL_ACTIVATION_PREFIX}{activation_id}"
        data = await db.get(key)
        if data and isinstance(data, dict):
            return ConditionalActivation.model_validate(data)
        return None

    async def get_activation_log(self, limit: int = 50, offset: int = 0) -> list[dict]:
        self._ensure_initialized()

        entries = await db.get(CONDITIONAL_LOG_PREFIX) or []
        return entries[offset : offset + limit]

    async def _log_event(self, activation: ConditionalActivation, action: str) -> None:
        entry = {
            "activation_id": activation.activation_id,
            "rule_id": activation.rule_id,
            "rule_name": activation.rule_name,
            "zone_id": activation.zone_id,
            "source_ip": activation.source_ip,
            "trigger_domain": activation.trigger_domain,
            "action": action,
            "timestamp": datetime.now(UTC).isoformat(),
        }

        entries = await db.get(CONDITIONAL_LOG_PREFIX) or []
        cutoff = datetime.now(UTC) - timedelta(seconds=TTL_NETWORK_LOG)
        kept: list[dict] = []
        for existing in entries:
            ts = existing.get("timestamp") if isinstance(existing, dict) else None
            if not isinstance(ts, str):
                kept.append(existing)
                continue
            try:
                if datetime.fromisoformat(ts.replace("Z", "+00:00")) >= cutoff:
                    kept.append(existing)
            except ValueError:
                kept.append(existing)
        kept.insert(0, entry)
        kept = kept[:1000]
        await db.set(CONDITIONAL_LOG_PREFIX, kept, expire=TTL_NETWORK_LOG)

    async def get_statistics(self) -> dict:
        rules = await self.get_rules()
        activations = await self.get_activations()
        active = [a for a in activations if a.status == ConditionalRuleStatus.ACTIVE]

        return {
            "total_rules": len(rules),
            "enabled_rules": sum(1 for r in rules if r.enabled),
            "active_activations": len(active),
            "total_activations_24h": sum(
                1
                for a in activations
                if a.activated_at > datetime.now(UTC) - timedelta(hours=24)
            ),
            "presets_available": len(PRESET_TEMPLATES),
        }

    async def get_health(self) -> dict:
        from .dns_query_monitor import DNSQueryMonitor, _default_log_path

        log_path = Path(_default_log_path())
        unbound_source = self._query_log_is_unbound()
        if unbound_source:
            logging_enabled = self._unbound_logs_queries()
            config_path = "/etc/unbound/unbound.conf"
        else:
            logging_enabled = self._dnsmasq_logs_queries()
            config_path = "/etc/dnsmasq.conf"

        log, enabled, rpz_dir_exists, monitor_running, unbound_running = (
            await asyncio.gather(
                asyncio.to_thread(self._query_log_health, log_path, unbound_source),
                logging_enabled,
                asyncio.to_thread(self._rpz_directory_available),
                DNSQueryMonitor.is_running_anywhere(),
                self._unbound_service_running(),
            )
        )
        checks, log_issue = log
        checks.update(
            log_queries_enabled=enabled,
            rpz_dir_exists=rpz_dir_exists,
            monitor_running=monitor_running,
            unbound_running=unbound_running,
        )
        issues = [log_issue] if log_issue else []
        if not enabled:
            issues.append(
                f"log-queries not enabled in {config_path} - "
                "DNS queries will not be logged for trigger detection."
            )
        if not rpz_dir_exists:
            issues.append(f"RPZ directory {DEFAULT_RPZ_DIR} is missing or unavailable.")
        if not monitor_running:
            issues.append(
                "DNS query monitor has no heartbeat from this process or "
                "gadnet-enforcer - trigger domains will not be detected."
            )
        if not unbound_running:
            issues.append("Unbound DNS server status could not be confirmed.")
        return {"healthy": not issues, "checks": checks, "issues": issues}

    @staticmethod
    def _query_log_health(
        path: Path, unbound_source: bool
    ) -> tuple[dict[str, bool], str | None]:
        from .dns_query_monitor import (
            _QUERY_PATTERN,
            _UNBOUND_QUERY_PATTERN,
            _looks_like_dns_query,
        )

        checks = {
            "log_file_exists": False,
            "log_readable": False,
            "log_format_matches": False,
        }
        try:
            mode = path.stat().st_mode
            checks["log_file_exists"] = True
            if not stat.S_ISREG(mode):
                return checks, f"DNS query log at {path} is not a regular file."
            with open(path, "rb") as query_log:
                start = max(0, query_log.seek(0, os.SEEK_END) - _QUERY_LOG_TAIL_BYTES)
                query_log.seek(max(0, start - 1))
                if start:
                    starts_on_line = query_log.read(1) == b"\n"
                else:
                    starts_on_line = True
                tail = query_log.read(_QUERY_LOG_TAIL_BYTES)
        except FileNotFoundError:
            checks["log_file_exists"] = False
            daemon = "Unbound" if unbound_source else "dnsmasq"
            return (
                checks,
                f"DNS query log not found at {path}. Verify logging in {daemon}.",
            )
        except PermissionError:
            return (
                checks,
                f"DNS query log at {path} is not readable by the gadnet user.",
            )
        except OSError as exc:
            return (
                checks,
                f"DNS query log at {path} could not be read ({str(exc)[:200]}).",
            )

        checks["log_readable"] = True
        if not starts_on_line:
            tail = tail.partition(b"\n")[2]
        candidates = [
            line
            for line in tail.decode("utf-8", errors="replace").splitlines()
            if _looks_like_dns_query(line)
        ]
        if not candidates:
            return checks, None
        if any(
            _QUERY_PATTERN.search(line) or _UNBOUND_QUERY_PATTERN.search(line)
            for line in candidates[-5:]
        ):
            checks["log_format_matches"] = True
            return checks, None
        return (
            checks,
            f"DNS query log format at {path} did not match supported query formats.",
        )

    @staticmethod
    def _rpz_directory_available() -> bool:
        try:
            return Path(DEFAULT_RPZ_DIR).is_dir()
        except OSError:
            return False

    @staticmethod
    async def _unbound_service_running() -> bool:
        from ...infrastructure.system.privileged import priv_command_argv
        from ...infrastructure.system.subprocess_manager import run_command_with_timeout

        try:
            returncode, _, _ = await run_command_with_timeout(
                priv_command_argv("unbound-control", "status"), timeout=10.0
            )
            return returncode == 0
        except Exception as exc:
            _audit_silent_logger.debug("Unbound status probe failed", exc_info=exc)
            return False

    async def _generate_conditional_rpz(
        self, rule: ConditionalRule, activation: ConditionalActivation
    ) -> bool:
        if self._enforcement_deferred("generate conditional RPZ"):
            return False
        try:
            rpz_name = _activation_rpz_name(activation)
            blocked_set = set(rule.blocked_domains)

            if not await self._rpz_generator.generate_zone_rpz(rpz_name, blocked_set):
                return False
            await self._regenerate_conditional_config(
                current_activation=activation, expected_rule=rule, require_valid=True
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to generate conditional RPZ: {e}"
            )
            return False

    async def _remove_conditional_rpz(self, activation: ConditionalActivation) -> bool:
        if self._enforcement_deferred("remove conditional RPZ"):
            return False
        try:
            rpz_name = _activation_rpz_name(activation)
            if await self._rpz_generator.remove_zone_rpz(rpz_name) is not True:
                return False
            await self._regenerate_conditional_config(require_valid=True)
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to remove conditional RPZ: {e}")
            return False

    async def _apply_always_rule(
        self, rule: ConditionalRule, *, require_applied: bool = False
    ) -> None:
        if self._enforcement_deferred("apply always-mode RPZ"):
            if require_applied:
                raise RuntimeError("Always-mode RPZ enforcement is deferred")
            return
        try:
            rpz_name = f"conditional_always_{rule.rule_id}"
            sched = getattr(rule, "schedule", None)
            active = True
            if sched is not None:
                try:
                    active = sched.is_active(datetime.now(UTC))
                except Exception as error:
                    _audit_silent_logger.debug(
                        "Always-mode schedule evaluation failed", exc_info=error
                    )
            if active:
                applied = await self._rpz_generator.generate_zone_rpz(
                    rpz_name, set(rule.blocked_domains)
                )
            else:
                applied = await self._rpz_generator.remove_zone_rpz(rpz_name)
            if not applied:
                raise RuntimeError("Always-mode RPZ change was not confirmed")
        except Exception as error:
            if require_applied:
                raise
            get_module_logger(__name__).error(
                f"Failed to generate always-mode RPZ for '{rule.name}': {error}"
            )

    async def _remove_always_rpz(self, rule_id: str) -> None:
        if self._enforcement_deferred("remove always-mode RPZ"):
            return
        try:
            rpz_name = f"conditional_always_{rule_id}"
            await self._rpz_generator.remove_zone_rpz(rpz_name)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to remove always-mode RPZ for rule {rule_id}: {e}"
            )

    async def _apply_always_rules(self, *, require_applied: bool = False) -> None:
        try:
            rules = (
                await self.get_rules(primary_only=True)
                if require_applied
                else await self.get_rules()
            )
            for rule in rules:
                if rule.mode == ConditionalRuleMode.ALWAYS and rule.enabled:
                    await self._apply_always_rule(rule, require_applied=require_applied)
        except Exception as error:
            if require_applied:
                raise
            get_module_logger(__name__).error(
                f"Failed to apply always-mode rules: {error}"
            )

    @staticmethod
    async def _dnsmasq_logs_queries() -> bool:
        try:
            dnsmasq_conf = Path("/etc/dnsmasq.conf")
            if not await asyncio.to_thread(dnsmasq_conf.exists):
                return False
            content = await asyncio.to_thread(dnsmasq_conf.read_text)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
            return False
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if stripped == "log-queries" or stripped.startswith("log-queries="):
                return True
        return False

    @staticmethod
    def _query_log_is_unbound() -> bool:
        from .dns_query_monitor import _default_log_path

        return "/unbound/" in _default_log_path()

    @staticmethod
    async def _unbound_logs_queries() -> bool:
        conf = Path("/etc/unbound/unbound.conf")
        try:
            content = await asyncio.to_thread(conf.read_text)
        except Exception:
            return False
        return any(
            line.split("#", 1)[0].strip().replace(" ", "") == "log-queries:yes"
            for line in content.splitlines()
        )

    async def _ensure_log_queries_enabled(self) -> bool:
        if self._query_log_is_unbound():
            return await self._unbound_logs_queries()
        if self._enforcement_deferred("enable dnsmasq log-queries"):
            return False
        conf_path = Path("/etc/dnsmasq.conf")
        try:
            if not await asyncio.to_thread(conf_path.exists):
                get_module_logger(__name__).warning(
                    "Cannot enable log-queries: /etc/dnsmasq.conf not found"
                )
                return False

            content = await asyncio.to_thread(conf_path.read_text)

            for line in content.splitlines():
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                if stripped == "log-queries" or stripped.startswith("log-queries="):
                    return True

            new_content, count = _re.subn(
                r"(^\s*)#\s*(log-queries(?:=.*)?\s*$)",
                r"\1\2",
                content,
                flags=_re.MULTILINE,
            )

            if count == 0:
                new_content = (
                    content.rstrip()
                    + "\n\n# Added by ConditionalBlockManager\nlog-queries\n"
                )

            await _atomic_write(conf_path, new_content)

            try:
                from ..zones.manager import zone_manager

                success = await zone_manager._dhcp_svc.restart_dnsmasq()
                if success:
                    get_module_logger(__name__).info(
                        "Enabled log-queries in /etc/dnsmasq.conf and restarted dnsmasq"
                    )
                else:
                    get_module_logger(__name__).error(
                        "Failed to restart dnsmasq after enabling log-queries."
                    )
            except Exception as e:
                get_module_logger(__name__).error(f"Failed to restart dnsmasq: {e}")

            try:
                log_path = Path("/var/log/dnsmasq.log")
                if log_path.exists():
                    await asyncio.to_thread(os.chmod, str(log_path), 0o640)
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F16.C3 chmod best-effort)",
                    exc_info=_audit_exc,
                )

            await audit_logger.log_security_event(
                event_type="dns_log_queries_enabled",
                username="system",
                severity="medium",
                details={
                    "trigger": "conditional_rule_creation",
                    "file": str(conf_path),
                    "gdpr_note": (
                        "DNS query logging enabled — household queries now "
                        "persisted to dnsmasq log "
                        "(should be rotated via logrotate)."
                    ),
                },
            )

            get_module_logger(__name__).info(
                "Enabled log-queries in dnsmasq config for conditional blocking trigger detection. "
                "GDPR note: ensure logs are rotated daily/7d (F16.C3)."
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to ensure log-queries: {e}")
            return False

    async def _safe_reload_unbound(self) -> bool:
        if self._enforcement_deferred("reload unbound"):
            return False
        try:
            from .unbound_utils import reload_needed

            if not await reload_needed():
                get_module_logger(__name__).debug(
                    "Conditional reload skipped - Unbound configuration unchanged"
                )
                return True
        except Exception as e:
            get_module_logger(__name__).debug(f"reload_needed unavailable: {e}")
        try:
            from .unbound_config_generator import unbound_config_generator

            valid, check_msg = await unbound_config_generator.check_config()
            if not valid:
                get_module_logger(__name__).error(
                    f"Aborting Unbound reload - config invalid: {check_msg}"
                )
                if not IS_DEVELOPMENT:
                    try:
                        await audit_logger.log_security_event(
                            event_type="dns_rpz_apply_failed",
                            username="system",
                            details={"reason": check_msg, "stage": "pre-reload"},
                            severity="high",
                        )
                    except Exception as _audit_exc:
                        _audit_silent_logger.debug(
                            "Suppressed exception (F-DNS.2.4 audit best-effort)",
                            exc_info=_audit_exc,
                        )
                return False
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Config check unavailable, proceeding with reload: {e}"
            )
        return await reload_unbound()

    async def _regenerate_conditional_config(
        self,
        current_activation: ConditionalActivation | None = None,
        *,
        expected_rule: ConditionalRule | None = None,
        require_valid: bool = False,
    ) -> bool:
        if self._enforcement_deferred("regenerate conditional unbound config"):
            return False
        try:
            timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            lines = [
                "# GADNET DNS Filter - Conditional RPZ Zone Configuration",
                "# Generated automatically - DO NOT EDIT",
                f"# Updated: {timestamp}",
                "",
            ]

            async with self._conditional_include_lock:
                rules = await self.get_rules(primary_only=True)
                rules_by_id = {rule.rule_id: rule for rule in rules}
                active = await self.get_active_activations(primary_only=True)
                if current_activation is not None:
                    owner = rules_by_id.get(current_activation.rule_id)
                    if not owner or not owner.enabled:
                        raise RuntimeError(
                            "Pending conditional activation has no enabled rule"
                        )
                    if expected_rule is not None and owner.model_dump(
                        exclude={"created_at", "updated_at"}
                    ) != expected_rule.model_dump(exclude={"created_at", "updated_at"}):
                        raise RuntimeError("Conditional rule changed during activation")
                    if not any(
                        row.activation_id == current_activation.activation_id
                        for row in active
                    ):
                        active.append(current_activation)

                for rule in rules:
                    if rule.mode == ConditionalRuleMode.ALWAYS and rule.enabled:
                        lines.extend(
                            self._conditional_rpz_section(
                                rule,
                                f"conditional_always_{rule.rule_id}",
                                f"Always-active: {_comment_text(rule.name)}",
                                "gadnet-conditional-always",
                            )
                        )
                for activation in active:
                    rule = rules_by_id.get(activation.rule_id)
                    if not rule or not rule.enabled:
                        continue
                    section = self._conditional_rpz_section(
                        rule,
                        _activation_rpz_name(activation),
                        f"Triggered: {_comment_text(activation.rule_name)} "
                        f"(zone: {activation.zone_id})",
                        f"gadnet-conditional-{activation.zone_id}",
                    )
                    if (
                        not section
                        and current_activation is not None
                        and activation.activation_id == current_activation.activation_id
                    ):
                        raise RuntimeError(
                            "Pending conditional RPZ file is unavailable"
                        )
                    lines.extend(section)

                await self._sync_conditional_dnsmasq(rules)
                return await self._publish_conditional_include(
                    "\n".join(lines), require_valid=require_valid
                )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to regenerate conditional RPZ config: {e}"
            )
            if require_valid:
                raise
            return True

    def _conditional_rpz_section(
        self, rule: ConditionalRule, rpz_name: str, comment: str, log_name: str
    ) -> list[str]:
        if _unsafe_rpz_name(rpz_name):
            return []
        rpz_file = Path(DEFAULT_RPZ_DIR) / f"{rpz_name}.rpz"
        if not rpz_file.is_file():
            return []
        lines = [
            f"# {comment}",
            "rpz:",
            f'    name: "{rpz_name}.rpz"',
            f'    zonefile: "{rpz_file}"',
            "    rpz-log: yes",
            f'    rpz-log-name: "{log_name}"',
        ]
        if rule.mode == ConditionalRuleMode.TRIGGERED or _scoped(rule):
            lines.append(f'    tags: "{self._get_conditional_tag(rule.rule_id)}"')
        lines.append("")
        return lines

    @staticmethod
    async def _sync_conditional_dnsmasq(rules: list[ConditionalRule]) -> None:
        dnsmasq_changed = await sync_dnsmasq_ipsets(rules)
        if dnsmasq_changed:
            try:
                from ..zones.manager import zone_manager

                success = await zone_manager._dhcp_svc.restart_dnsmasq()
                if success:
                    get_module_logger(__name__).info(
                        "Restarted dnsmasq after ipset configuration change."
                    )
                else:
                    get_module_logger(__name__).error(
                        "Failed to restart dnsmasq (safe restart method returned False)."
                    )
            except Exception as e:
                get_module_logger(__name__).error(f"Failed to restart dnsmasq: {e}")

    async def _publish_conditional_include(
        self, content: str, *, require_valid: bool
    ) -> bool:
        config_path = Path(CONDITIONAL_RPZ_CONF)
        from .unbound_utils import config_digest, validate_unbound_config

        try:
            previous = await asyncio.to_thread(config_path.read_text, encoding="utf-8")
        except FileNotFoundError:
            previous = None
        if previous is not None and config_digest(previous) == config_digest(content):
            return False

        await _atomic_write(config_path, content)
        ok, msg = await validate_unbound_config()
        if not ok:
            get_module_logger(__name__).error(
                "Generated conditional config invalid: %s. Restoring previous config.",
                msg,
            )
            await _atomic_write(config_path, previous if previous is not None else "")
            if require_valid:
                raise RuntimeError(f"Conditional RPZ include rejected: {msg}")
        else:
            get_module_logger(__name__).debug("Regenerated conditional RPZ config")
        return True

    async def _sync_tags_config(self) -> bool:
        async with self._held("_sync_tags_config"):
            return await self._sync_tags_config_locked()

    async def _sync_tags_config_locked(
        self, *, pending: ConditionalActivation | None = None
    ) -> bool:
        if self._enforcement_deferred("sync unbound tags config"):
            return False
        from .category_manager import category_manager

        async def load_tags() -> tuple[dict[str, str], dict[str, list[str]]]:
            return await self.get_tag_requirements(pending=pending)

        try:
            success, message = await category_manager._trigger_reapply(
                load_conditional_tags=load_tags
            )
        except Exception as exc:
            success, message = False, str(exc)
        if not success:
            get_module_logger(__name__).error(
                "Conditional tag sync refused: %s", message
            )
        return success

    @staticmethod
    def _without_orphan_triggered_rpz(owned: set[str]) -> str | None:
        try:
            content = Path(CONDITIONAL_RPZ_CONF).read_text(encoding="utf-8")
        except FileNotFoundError:
            return None

        replacement = _TRIGGERED_RPZ_SECTION_RE.sub(
            lambda match: match[0] if match[1] in owned else "", content
        )
        return replacement if replacement != content else None

    @staticmethod
    def _orphan_triggered_rpz_files(owned: set[str]) -> list[str]:
        from .unbound_utils import _reload_watch_paths

        try:
            with os.scandir(DEFAULT_RPZ_DIR) as entries:
                candidates = {
                    entry.name
                    for entry in entries
                    if _TRIGGERED_RPZ_FILE_RE.fullmatch(entry.name)
                    and entry.name.removesuffix(".rpz") not in owned
                    and entry.is_file(follow_symlinks=False)
                }
        except FileNotFoundError:
            return []
        if not candidates:
            return []

        roots, (conf_dir, _) = _reload_watch_paths()
        conditional = Path(CONDITIONAL_RPZ_CONF)
        with os.scandir(conf_dir) as entries:
            includes = {
                Path(entry.path) for entry in entries if entry.name.endswith(".conf")
            }
        standard_include = f'"{conf_dir / "*.conf"}"'
        for config in set(roots) | includes | {conditional}:
            if (
                config == conditional
                and not config.exists()
                and not config.is_symlink()
            ):
                continue
            if not config.is_file():
                return []
            content = config.read_text(encoding="utf-8")
            candidates.difference_update(
                match[0] for match in _TRIGGERED_RPZ_FILE_RE.finditer(content)
            )
            for line in content.splitlines():
                directive = _UNBOUND_INCLUDE_RE.match(line)
                if directive and (
                    config not in roots or directive[1].strip() != standard_include
                ):
                    return []
                reference = _UNBOUND_ZONEFILE_RE.match(line)
                if reference:
                    path = Path(reference[1] or reference[2])
                    if not path.is_absolute():
                        return []
                    candidates.discard(path.resolve().name)
            if not candidates:
                return []

        generated = []
        for filename in sorted(candidates):
            name = filename.removesuffix(".rpz")
            try:
                with (Path(DEFAULT_RPZ_DIR) / filename).open("rb") as zone_file:
                    if (
                        zone_file.readline(256).rstrip()
                        != f"; RPZ zone: {name}".encode()
                    ):
                        continue
                    if (
                        zone_file.readline(256).rstrip()
                        != b"; Generated by GADNET DNS Filter"
                    ):
                        continue
            except FileNotFoundError:
                get_module_logger(__name__).debug("RPZ file disappeared: %s", filename)
                continue
            generated.append(name)
        return generated

    async def _reconcile_triggered_rpz(
        self, activations: list[ConditionalActivation]
    ) -> None:
        now = datetime.now(UTC)
        owned = {
            _activation_rpz_name(activation)
            for activation in activations
            if activation.status == ConditionalRuleStatus.ACTIVE
            and activation.expires_at > now
        }
        async with self._conditional_include_lock:
            replacement = await asyncio.to_thread(
                self._without_orphan_triggered_rpz, owned
            )
            if replacement is not None:
                self._reconcile_rpz_pending = True
                await self._publish_conditional_include(replacement, require_valid=True)
            try:
                files = await asyncio.to_thread(self._orphan_triggered_rpz_files, owned)
            except (OSError, UnicodeError, RuntimeError) as exc:
                get_module_logger(__name__).warning(
                    "Could not verify orphaned conditional RPZ files: %s", exc
                )
                files = []
            if self._reconcile_rpz_pending or files:
                self._reconcile_rpz_pending = not await self._safe_reload_unbound()
            if not self._reconcile_rpz_pending:
                for name in files[:_RPZ_CLEANUP_BATCH]:
                    await finish_task(
                        asyncio.create_task(self._rpz_generator.remove_zone_rpz(name))
                    )

    async def reconcile_enforcement_state(self) -> dict[str, int]:
        stats = {"expired": 0, "orphans_removed": 0}
        if self._read_only:
            return stats
        self._ensure_initialized()

        now = datetime.now(UTC)

        for activation in await self.get_activations(primary_only=True):
            if activation.status == ConditionalRuleStatus.DEACTIVATING or (
                activation.status == ConditionalRuleStatus.ACTIVE
                and activation.expires_at <= now
            ):
                get_module_logger(__name__).warning(
                    "Reconciler processing conditional deactivation %s (rule '%s', "
                    "zone '%s', due %s)",
                    activation.activation_id,
                    activation.rule_name,
                    activation.zone_id,
                    activation.expires_at.isoformat(),
                )
                if await self.deactivate(activation.activation_id, due_at=now):
                    stats["expired"] += 1

        cfg = DNSConfig()
        prefixes = (
            cfg.DNS_COND_IPTABLES_CHAIN_PREFIX,
            cfg.DNS_COND_PORT_CHAIN_PREFIX,
        )
        async with self._held("reconcile_enforcement_state"):
            activations = await self.get_activations(primary_only=True)
            live = {
                a.activation_id
                for a in activations
                if a.status
                in (ConditionalRuleStatus.ACTIVE, ConditionalRuleStatus.DEACTIVATING)
            }
            expected = {
                build_chain_name(prefix, activation_id)
                for activation_id in live
                for prefix in prefixes
            }
            orphans = await list_installed_chains(prefixes) - expected
            for chain in sorted(orphans):
                if chain.startswith(prefixes[1]):
                    ok = await remove_port_block(chain)
                else:
                    ok = await remove_block_chain(chain)
                if ok:
                    stats["orphans_removed"] += 1
                    get_module_logger(__name__).warning(
                        "Reconciler removed orphaned conditional chain %s — no "
                        "live activation owns it",
                        chain,
                    )

            await self._reconcile_triggered_rpz(activations)

        if stats["expired"] or stats["orphans_removed"]:
            try:
                await audit_logger.log_security_event(
                    event_type="dns_conditional_reconciled",
                    username="system",
                    details=dict(stats),
                    severity="medium",
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (reconcile audit best-effort)",
                    exc_info=_audit_exc,
                )
        return stats

    async def _reconcile_loop(self, interval: int) -> None:
        while True:
            try:
                await self.reconcile_enforcement_state()
            except asyncio.CancelledError:
                break
            except Exception as e:
                get_module_logger(__name__).error(
                    "Conditional enforcement reconcile failed: %s", e, exc_info=True
                )
            try:
                await asyncio.sleep(interval)
            except asyncio.CancelledError:
                break

    def start_reconciler(self) -> None:
        if self._read_only or self._reconcile_task is not None:
            return
        interval = DNSConfig().DNS_COND_RECONCILE_INTERVAL_SEC
        if interval <= 0:
            get_module_logger(__name__).warning(
                "Conditional enforcement reconciler disabled "
                "(DNS_COND_RECONCILE_INTERVAL_SEC=%d) — an activation whose "
                "in-memory timer never fires will stay blocked indefinitely",
                interval,
            )
            return
        self._reconcile_task = asyncio.create_task(
            self._reconcile_loop(interval), name="gadnet_conditional_reconciler"
        )
        get_module_logger(__name__).info(
            "Conditional enforcement reconciler started (every %ds)", interval
        )

    async def _renew_on_traffic(self, activation_id: str) -> bool:
        cfg = DNSConfig()
        if not cfg.DNS_COND_RENEW_ON_TRAFFIC:
            return False
        activation = await self._get_activation(activation_id)
        if not activation or activation.status != ConditionalRuleStatus.ACTIVE:
            return False
        rule = await self.get_rule(activation.rule_id)
        if not rule or rule.mode != ConditionalRuleMode.TRIGGERED:
            return False
        cap = cfg.DNS_COND_RENEW_MAX_MINUTES
        if cap and datetime.now(UTC) - activation.activated_at >= timedelta(
            minutes=cap
        ):
            return False
        trigger_ips = await get_ipset_members(TRIGGER_IPSET_V4)
        trigger_ips += await get_ipset_members(TRIGGER_IPSET_V6)
        for address in activation_addresses(activation):
            if host_address(address) and await has_recent_flow(
                address, trigger_ips, rule.timeout_minutes * 60
            ):
                break
        else:
            return False
        if await self.extend_timeout(activation_id) is None:
            return False
        get_module_logger(__name__).info(
            "Conditional rule '%s' kept for %s: %s still exchanging data "
            "with the trigger site",
            rule.name,
            activation.subject or activation.zone_id,
            address,
        )
        return True

    def _cancel_timeout(self, activation_id: str) -> None:
        timer = self._active_timers.pop(activation_id, None)
        if timer and timer is not asyncio.current_task() and not timer.done():
            timer.cancel()

    def _schedule_timeout(self, activation_id: str, seconds: int) -> None:
        self._cancel_timeout(activation_id)

        async def _timeout_handler():
            try:
                await asyncio.sleep(seconds)
                if await self._renew_on_traffic(activation_id):
                    return
                await self.deactivate(activation_id)
            except asyncio.CancelledError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Error in conditional timeout handler: {e}"
                )
            finally:
                if self._active_timers.get(activation_id) is asyncio.current_task():
                    self._active_timers.pop(activation_id, None)

        task = asyncio.create_task(_timeout_handler())
        self._active_timers[activation_id] = task

    async def cleanup_timers(self) -> None:
        if self._reconcile_task is not None:
            self._reconcile_task.cancel()
            self._reconcile_task = None
        cancelled = 0
        async with self._held("cleanup_timers"):
            for activation_id, task in self._active_timers.items():
                if not task.done():
                    task.cancel()
                    cancelled += 1
            self._active_timers.clear()
        get_module_logger(__name__).info(f"Cleaned up {cancelled} active timers")


conditional_block_manager = ConditionalBlockManager()

__all__ = [
    "PRESET_TEMPLATES",
    "ConditionalBlockManager",
    "conditional_block_manager",
]
