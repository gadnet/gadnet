#!/usr/bin/env python3

import asyncio
import ipaddress
from datetime import UTC, datetime

from api.core.database import db
from api.detection.models import CorrelationType, PushProtectionRule
from api.infrastructure.logging.audit_logger import audit_logger
from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.notifications.dispatch import (
    active_admin_uuids,
    admin_source_ip_or_users,
    notify_targets,
)

logger = get_module_logger(__name__)

REDIS_PREFIX = "push_protection_rule:"

_DEFAULT_FRAUD_TOPIC = "fraud-alert"
SUBSCRIPTION_PREFIX = "push_subscription:"
CALL_HIT_PREFIX = "fraud:call_hit:"
CALL_ALERT_PREFIX = "fraud:call_alert:"
_CALL_HITS_KEPT = 20
_PERSON_MAP_TTL_SECONDS = 30.0


class FraudAnalyzer:
    def __init__(self):
        self._rules_cache: list[PushProtectionRule] = []
        self._cache_time: float | None = None
        self._active_blocks: dict[str, dict] = {}
        self._person_map: tuple[float, dict[str, list[str]]] | None = None

    async def _get_rules(self) -> list[PushProtectionRule]:
        now = asyncio.get_event_loop().time()
        if self._cache_time is not None and now - self._cache_time < 10.0:
            return self._rules_cache

        try:
            rules = []
            cursor = 0
            while True:
                cursor, keys = await db.scan(
                    cursor=cursor, match=f"{REDIS_PREFIX}*", count=500
                )
                for key in keys:
                    data = await db.get(key)
                    if data:
                        r = PushProtectionRule.model_validate(data)
                        if r.enabled:
                            rules.append(r)
                if cursor == 0:
                    break
            self._rules_cache = rules
            self._cache_time = now
            return rules
        except Exception as e:
            logger.error(f"Failed to load push protection rules: {e}")
            return []

    async def enabled_rules(self) -> list[PushProtectionRule]:
        return list(await self._get_rules())

    async def _check_voip_conntrack(self, source_ip: str) -> bool:
        try:
            cmd = ["doas", "/usr/sbin/conntrack", "-L", "-p", "udp", "-s", source_ip]
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                if process.returncode != 1:
                    logger.debug(
                        f"conntrack returned {process.returncode}: {stderr.decode()}"
                    )
                return False

            output = stdout.decode("utf-8")
            lines = output.strip().split("\n")

            voip_ports = {"3478", "19302", "45395", "50318", "59234"}

            for line in lines:
                if not line:
                    continue
                is_assured = "ASSURED" in line

                parts = line.split()
                dport = None
                for part in parts:
                    if part.startswith("dport="):
                        dport = part.split("=")[1]
                        break

                if not dport:
                    continue

                if dport in voip_ports:
                    if is_assured or "bytes=" in line:
                        return True

                if is_assured and dport.isdigit() and int(dport) > 10000:
                    return True

            return False

        except Exception as e:
            logger.error(f"Error executing conntrack check: {e}")
            return False

    async def _send_webpush(
        self,
        source_ip: str,
        rule: PushProtectionRule,
        source: str = "dns",
        callers: dict[str, dict] | None = None,
    ):
        try:
            from api.core.config import get_faq_page_path
            from api.i18n import gettext as _

            topic = rule.help_topic or _DEFAULT_FRAUD_TOPIC
            help_url = f"{get_faq_page_path()}/{topic}?rule={rule.rule_id}"

            from api.infrastructure.notifications.alert_catalog import alert_enabled

            admins = (
                await active_admin_uuids(db)
                if alert_enabled("fraud_alert")
                else frozenset()
            )
            if callers:
                title = _("Warning: %(rule)s during a phone call") % {"rule": rule.name}
                body = _(
                    "%(people)s is on a phone call while %(domain)s was opened. "
                    "If the caller asks you to log in, confirm a payment or "
                    "install an app, hang up and call your bank yourself."
                ) % {
                    "people": ", ".join(sorted(callers)),
                    "domain": rule.trigger_domain,
                }
                if rule.description:
                    body = f"{rule.description}\n\n{body}"
            else:
                title = _("Warning: %(rule)s") % {"rule": rule.name}
                body = (
                    rule.description
                    if rule.description
                    else _("Possible fraud detected: %(domain)s")
                    % {"domain": rule.trigger_domain}
                )
            people = await self._user_uuids(callers or {})
            queued = await notify_targets(
                db,
                notification_type="fraud_alert",
                predicate=admin_source_ip_or_users(admins, source_ip, people),
                subject_users=people,
                level="alert",
                title=title,
                body=body,
                client_ip=source_ip,
                rule_name=rule.name,
                domain=rule.trigger_domain,
                url=help_url,
                topic=topic,
                tag=f"gadnet-fraud-{rule.rule_id}",
            )

            await audit_logger.log_security_event(
                event_type="fraud_alert_push_dispatched",
                username="system",
                severity="critical",
                details={
                    "client_ip": source_ip,
                    "trigger_domain": rule.trigger_domain,
                    "targets_count": queued,
                    "source": source,
                    **({"call_of": sorted(callers)} if callers else {}),
                },
            )

        except Exception as e:
            logger.error(f"Failed to dispatch fraud notification: {e}")

    @staticmethod
    def _remote_desktop_ports(enabled: bool) -> tuple[list[str], list[str]]:
        if not enabled:
            return [], []
        from api.core.config import get_config
        from api.network.dns_filter.models import _validate_port_specs

        cfg = get_config().dns
        tcp = _validate_port_specs(
            [p for p in cfg.FRAUD_REMOTE_DESKTOP_TCP_PORTS.split(",") if p.strip()]
        )
        udp = _validate_port_specs(
            [p for p in cfg.FRAUD_REMOTE_DESKTOP_UDP_PORTS.split(",") if p.strip()]
        )
        return tcp, udp

    async def _trigger_conditional_block(
        self, source_ip: str, rule: PushProtectionRule
    ):
        if not rule.blocked_domains and not rule.block_remote_desktop_ports:
            return

        try:
            from api.network.dns_filter.conditional_manager import (
                conditional_block_manager,
            )
            from api.network.dns_filter.models import (
                ConditionalRuleCreate,
                ConditionalRuleMode,
            )

            tcp_ports, udp_ports = self._remote_desktop_ports(
                rule.block_remote_desktop_ports
            )

            cr = await conditional_block_manager.get_rule(rule.rule_id)
            if not cr:
                cr_data = ConditionalRuleCreate(
                    name=f"Fraud Block: {rule.name}",
                    description="Auto-generated by Push Protection Fraud Analyzer. Do not edit directly.",
                    trigger_domains=[],
                    blocked_domains=rule.blocked_domains,
                    blocked_ports_tcp=tcp_ports,
                    blocked_ports_udp=udp_ports,
                    timeout_minutes=rule.block_duration_minutes,
                    mode=ConditionalRuleMode.TRIGGERED,
                    enabled=True,
                )
                cr = await conditional_block_manager.create_rule(cr_data)
                generated_rule_id = cr.rule_id
                cr.rule_id = rule.rule_id
                await db.set(
                    f"dns:conditional:rule:{rule.rule_id}", cr.model_dump(mode="json")
                )
                if generated_rule_id != rule.rule_id:
                    await db.delete(f"dns:conditional:rule:{generated_rule_id}")
            elif (
                cr.blocked_domains != rule.blocked_domains
                or cr.blocked_ports_tcp != tcp_ports
                or cr.blocked_ports_udp != udp_ports
                or cr.timeout_minutes != rule.block_duration_minutes
            ):
                cr.blocked_domains = rule.blocked_domains
                cr.blocked_ports_tcp = tcp_ports
                cr.blocked_ports_udp = udp_ports
                cr.timeout_minutes = rule.block_duration_minutes
                await db.set(
                    f"dns:conditional:rule:{rule.rule_id}", cr.model_dump(mode="json")
                )

            zone_id = "default"
            try:
                from api.network.dns_filter.unbound_utils import _resolve_zone

                zone_id = await _resolve_zone(source_ip) or "default"
            except ImportError:
                pass

            await conditional_block_manager.activate_rule(
                rule_id=rule.rule_id,
                zone_id=zone_id,
                source_ip=source_ip,
                trigger_domain=rule.trigger_domain,
            )
            logger.info(
                f"Triggered conditional block for {source_ip} due to {rule.trigger_domain}"
            )

            try:
                from api.network.dns_filter.dnsmasq_ipset_generator import (
                    _build_ipset_name,
                )

                now = asyncio.get_event_loop().time()
                self._active_blocks = {
                    ip: e
                    for ip, e in self._active_blocks.items()
                    if e.get("expires", 0) > now
                }
                self._active_blocks[source_ip] = {
                    "rule_id": rule.rule_id,
                    "blocked": {d.lower().strip(".") for d in rule.blocked_domains},
                    "ipset_v4": _build_ipset_name(rule.rule_id, is_v6=False),
                    "ipset_v6": _build_ipset_name(rule.rule_id, is_v6=True),
                    "expires": now + rule.block_duration_minutes * 60,
                }
            except Exception as e:
                logger.debug(f"Failed to arm SNI tool-block for {source_ip}: {e}")

        except Exception as e:
            logger.error(f"Failed to trigger conditional block: {e}")

    async def check_fraud_trigger(
        self,
        domain: str,
        source_ip: str,
        source: str = "dns",
        username: str | None = None,
    ) -> None:
        domain = domain.lower().strip(".")
        rules = await self._get_rules()

        for rule in rules:
            if domain == rule.trigger_domain or domain.endswith(
                f".{rule.trigger_domain}"
            ):
                logger.warning(
                    f"Fraud Trigger matched! Rule '{rule.name}' for IP {source_ip} "
                    f"(Domain: {domain}, source: {source})"
                )

                blocked = False
                if rule.blocked_domains or rule.block_remote_desktop_ports:
                    await self._trigger_conditional_block(source_ip, rule)
                    blocked = True

                should_alert = True
                callers: dict[str, dict] = {}
                if rule.correlation_type == CorrelationType.UDP_VOICE:
                    should_alert = await self._check_voip_conntrack(source_ip)
                elif rule.correlation_type == CorrelationType.PERSON_CALL:
                    await self._record_call_hit(rule, domain, source_ip, username)
                    found = await self._callers(source_ip, username)
                    callers = {
                        person: rec
                        for person, rec in found.items()
                        if await self._call_alert_due(rule.rule_id, person)
                    }
                    should_alert = bool(callers)

                if should_alert or blocked:
                    await self._send_webpush(
                        source_ip, rule, source=source, callers=callers
                    )

    async def _addresses_by_person(self) -> dict[str, list[str]]:
        now = asyncio.get_running_loop().time()
        if self._person_map and now - self._person_map[0] < _PERSON_MAP_TTL_SECONDS:
            return self._person_map[1]
        try:
            from api.network.dns_filter.category_manager import category_manager

            _zones, _devices, by_person = await category_manager._build_zone_inputs()
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Call protection: person map unavailable: {e}")
            return {}
        self._person_map = (now, by_person)
        return by_person

    async def _callers(self, source_ip: str, username: str | None) -> dict[str, dict]:
        from api.browser import call_state

        if not call_state.enabled():
            return {}
        calling = await call_state.people_in_call()
        if not calling:
            return {}
        people = {username} if username else set()
        by_person = await self._addresses_by_person()
        people |= {p for p, ips in by_person.items() if source_ip in ips}
        return {p: calling[p] for p in people if p in calling}

    async def _record_call_hit(
        self,
        rule: PushProtectionRule,
        domain: str,
        source_ip: str,
        username: str | None,
    ) -> None:
        from api.browser import call_state

        ttl = call_state.lookback_seconds()
        if not ttl or not call_state.enabled():
            return
        entry = {
            "rule_id": rule.rule_id,
            "domain": domain,
            "ip": source_ip,
            "at": datetime.now(UTC).isoformat(),
        }
        keys = [f"{CALL_HIT_PREFIX}ip:{source_ip}"]
        if username:
            keys.append(f"{CALL_HIT_PREFIX}user:{username}")
        for key in keys:
            try:
                rows = await db.get(key)
                kept = [
                    r
                    for r in (rows if isinstance(rows, list) else [])
                    if isinstance(r, dict) and r.get("rule_id") != rule.rule_id
                ][-(_CALL_HITS_KEPT - 1) :]
                await db.set(key, [*kept, entry], expire=ttl)
            except Exception as e:  # noqa: BLE001
                logger.debug(f"Call protection: hit not recorded: {e}")

    async def _call_alert_due(self, rule_id: str, username: str) -> bool:
        from api.browser import call_state

        try:
            return bool(
                await db.set_nx(
                    f"{CALL_ALERT_PREFIX}{rule_id}:{username}",
                    "1",
                    expire=call_state.alert_cooldown_seconds(),
                )
            )
        except Exception:  # noqa: BLE001
            return True

    @staticmethod
    async def _user_uuids(people: dict[str, dict]) -> frozenset[str]:
        out: set[str] = set()
        for username in people:
            try:
                row = await db.get_user_by_username(username)
            except Exception:  # noqa: BLE001
                row = None
            if isinstance(row, dict) and row.get("uuid"):
                out.add(str(row["uuid"]))
        return frozenset(out)

    async def on_call_started(self, username: str) -> int:
        from api.browser import call_state

        if not call_state.enabled() or not call_state.lookback_seconds():
            return 0
        rules = {
            r.rule_id: r
            for r in await self._get_rules()
            if r.correlation_type == CorrelationType.PERSON_CALL
        }
        if not rules:
            return 0
        by_person = await self._addresses_by_person()
        keys = [f"{CALL_HIT_PREFIX}user:{username}"] + [
            f"{CALL_HIT_PREFIX}ip:{ip}" for ip in by_person.get(username, [])
        ]
        latest: dict[str, dict] = {}
        for key in keys:
            try:
                rows = await db.get(key)
            except Exception:  # noqa: BLE001
                rows = None
            for row in rows if isinstance(rows, list) else []:
                if not isinstance(row, dict) or row.get("rule_id") not in rules:
                    continue
                known = latest.get(row["rule_id"])
                if known is None or str(row.get("at")) > str(known.get("at")):
                    latest[row["rule_id"]] = row
        if not latest:
            return 0
        record = await call_state.call_for(username) or {}
        sent = 0
        for rule_id, row in latest.items():
            if not await self._call_alert_due(rule_id, username):
                continue
            await self._send_webpush(
                str(row.get("ip") or ""),
                rules[rule_id],
                source="call_start",
                callers={username: record},
            )
            sent += 1
        return sent

    async def report_remote_hit(self, username: str, domain: str) -> bool:
        from api.browser import call_state

        domain = domain.lower().strip(".")
        record = await call_state.call_for(username)
        if not domain or record is None:
            return False
        for rule in await self._get_rules():
            if rule.correlation_type != CorrelationType.PERSON_CALL:
                continue
            if domain != rule.trigger_domain and not domain.endswith(
                f".{rule.trigger_domain}"
            ):
                continue
            if not await self._call_alert_due(rule.rule_id, username):
                return False
            await self._send_webpush(
                "", rule, source="remote_browser", callers={username: record}
            )
            return True
        return False

    async def enforce_blocked_tool_sni(
        self, sni: str, src_ip: str, dst_ip: str
    ) -> bool:
        entry = self._active_blocks.get(src_ip)
        if not entry:
            return False
        if asyncio.get_event_loop().time() > entry.get("expires", 0):
            self._active_blocks.pop(src_ip, None)
            return False

        host = sni.lower().strip(".")
        blocked = entry.get("blocked", set())
        if not any(host == d or host.endswith(f".{d}") for d in blocked):
            return False

        try:
            is_v6 = ipaddress.ip_address(dst_ip).version == 6
        except ValueError:
            return False

        try:
            from api.network.dns_filter.conditional_l3_enforcer import flush_conntrack
            from api.network.dns_filter.dnsmasq_ipset_generator import add_ipset_member

            ipset_name = entry["ipset_v6"] if is_v6 else entry["ipset_v4"]
            await add_ipset_member(ipset_name, dst_ip)
            if is_v6:
                await flush_conntrack([], [src_ip], [], [dst_ip])
            else:
                await flush_conntrack([src_ip], [], [dst_ip], [])

            await audit_logger.log_security_event(
                event_type="fraud_sni_tool_blocked",
                username="system",
                severity="critical",
                details={
                    "client_ip": src_ip,
                    "tool_domain": host,
                    "blocked_ip": dst_ip,
                    "rule_id": entry.get("rule_id"),
                    "source": "sni",
                },
            )
            logger.warning(
                f"SNI tool-block: {src_ip} -> {host} ({dst_ip}) added to {ipset_name}"
            )
            return True
        except Exception as e:
            logger.error(f"Failed SNI tool-block for {src_ip}->{dst_ip}: {e}")
            return False


fraud_analyzer = FraudAnalyzer()
