#!/usr/bin/env python3

import ipaddress
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ...core.config import IS_WINDOWS
from ...infrastructure.logging.logger_factory import get_module_logger


@dataclass
class BlockRule:

    source_ip: str
    reason: str
    created_at: float = field(default_factory=time.monotonic)
    expires_at: float = 0.0
    chain: str = "FORWARD"


DEFAULT_BLOCK_DURATION = 300

CHAIN_NAME = "GADNET_TLS_FP"

BLOCK_ROW_PREFIX = "tls_fp_block:"


NFT_SET_V4 = "G_TLSFP_V4"
NFT_SET_V6 = "G_TLSFP_V6"


def _nft_set_for(ip: str) -> str:
    return NFT_SET_V6 if ipaddress.ip_address(ip).version == 6 else NFT_SET_V4


def _canonical_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return ip


def nft_chain_rules() -> list[str]:
    from ..netfilter.expr import comment

    return [
        f"ip saddr @{NFT_SET_V4} counter drop {comment('gadnet:tls_fp:v4')}",
        f"ip6 saddr @{NFT_SET_V6} counter drop {comment('gadnet:tls_fp:v6')}",
    ]


def nft_declare_sets():
    from ..netfilter import nft

    return (
        nft.NftScript()
        .add_set(NFT_SET_V4, "ipv4_addr", flags=("timeout",))
        .add_set(NFT_SET_V6, "ipv6_addr", flags=("timeout",))
    )


def _configured_block_duration() -> int:
    from ...core.config import _get_system_value

    try:
        return max(
            30,
            int(_get_system_value("TLS_FP_BLOCK_DURATION_SEC", DEFAULT_BLOCK_DURATION)),
        )
    except (TypeError, ValueError):
        return DEFAULT_BLOCK_DURATION


class TLSEnforcer:

    def __init__(self):
        self._logger = get_module_logger(__name__)
        self._active_rules: dict[str, BlockRule] = {}
        self._chain_initialized = False

    async def initialize(self) -> bool:
        if IS_WINDOWS:
            self._logger.info("TLS enforcer: iptables not available on Windows")
            return False

        return await self._initialize_nft()

    async def _initialize_nft(self) -> bool:
        from ..netfilter import names, nft

        before = nft_declare_sets().flush_set(NFT_SET_V4).flush_set(NFT_SET_V6)
        try:
            await nft.replace_chain(names.TLS_FP, nft_chain_rules(), before=before)
        except Exception as e:
            self._chain_initialized = False
            self._logger.warning(
                f"TLS enforcer: nft chain {names.TLS_FP} unavailable - "
                f"fingerprint blocking is INACTIVE: {e}"
            )
            return False
        self._active_rules.clear()
        await self._purge_block_rows()
        self._chain_initialized = True
        self._logger.info(f"TLS enforcer: nft chain {names.TLS_FP} initialized")
        return True

    async def _nft_block(self, source_ip: str, duration: int) -> bool:
        from ..netfilter import nft

        try:
            await nft.add_elements(
                _nft_set_for(source_ip), [_canonical_ip(source_ip)], timeout=duration
            )
            return True
        except Exception as e:
            self._logger.warning(f"TLS enforcer: nft add of {source_ip} failed: {e}")
            return False

    async def _nft_rearm(self, source_ip: str, duration: int) -> bool:
        from ..netfilter import nft

        set_name = _nft_set_for(source_ip)
        ip = _canonical_ip(source_ip)
        try:
            await nft.apply(
                nft.NftScript()
                .destroy_elements(set_name, [ip])
                .add_elements(set_name, [ip], timeout=duration)
            )
            return True
        except Exception as e:
            self._logger.warning(f"TLS enforcer: nft re-arm of {source_ip} failed: {e}")
            return False

    async def _nft_unblock(self, source_ip: str) -> bool:
        from ..netfilter import nft

        try:
            await nft.destroy_elements(
                _nft_set_for(source_ip), [_canonical_ip(source_ip)]
            )
            return True
        except Exception as e:
            self._logger.warning(
                f"TLS enforcer: nft removal of {source_ip} failed: {e}"
            )
            return False

    async def _nft_blocked_ips(self) -> set[str]:
        from ..netfilter import nft

        ips: set[str] = set()
        for name in (NFT_SET_V4, NFT_SET_V6):
            try:
                info = await nft.list_set(name)
            except Exception as e:
                self._logger.debug(f"TLS enforcer: listing {name} failed: {e}")
                continue
            for value in nft.element_values(info):
                try:
                    ips.add(str(ipaddress.ip_address(value)))
                except ValueError:
                    continue
        return ips

    @staticmethod
    def _validate_ip(ip: str) -> bool:
        try:
            ipaddress.ip_address(ip)
            return True
        except (ValueError, TypeError):
            return False

    @staticmethod
    async def _is_admin_source(source_ip: str) -> bool:
        try:
            from ...detection.enforcement_gate import _is_admin_device
            from ..infrastructure.lease_lookup import resolve_mac_from_ip

            mac = await resolve_mac_from_ip(source_ip)
        except Exception:  # noqa: BLE001
            return False
        if not mac:
            return False
        return await _is_admin_device(mac)

    async def block_ip(
        self,
        source_ip: str,
        reason: str = "",
        duration: int | None = None,
        *,
        zone_opt_in: str | None = None,
    ) -> bool:
        if duration is None:
            duration = _configured_block_duration()

        if not self._validate_ip(source_ip):
            self._logger.warning(f"TLS enforcer: Invalid IP address: {source_ip!r}")
            return False

        if IS_WINDOWS:
            self._logger.debug(f"TLS enforcer (Windows): Would block {source_ip}")
            return False

        if not await self._tls_block_permitted(
            source_ip, reason, duration, zone_opt_in
        ):
            return False
        if await self._skip_tls_block_for_admin(source_ip, reason, duration):
            return False

        if not self._chain_initialized:
            self._logger.warning(
                f"TLS enforcer: chain {CHAIN_NAME} not initialized - "
                f"refusing to claim a block for {source_ip}"
            )
            return False

        existing = self._active_rules.get(source_ip)
        if existing is not None:
            if not await self._nft_rearm(source_ip, duration):
                return False
            existing.expires_at = time.monotonic() + duration
            await self._persist_block(source_ip, existing.reason, duration)
            return True

        try:
            landed = await self._nft_block(source_ip, duration)
            if not landed:
                self._logger.error(
                    f"TLS enforcer: nftables refused the DROP element for "
                    f"{source_ip} - NOT blocked"
                )
                return False

            rule = BlockRule(
                source_ip=source_ip,
                reason=reason,
                expires_at=time.monotonic() + duration,
            )
            self._active_rules[source_ip] = rule
            await self._persist_block(source_ip, reason, duration)

            self._logger.info(
                f"TLS enforcer: Blocked {source_ip} for {duration}s "
                f"(reason: {reason})"
            )
            await self._notify_match(source_ip, reason, blocked=True, duration=duration)
            return True

        except Exception as e:
            self._logger.error(f"TLS enforcer: Failed to block {source_ip}: {e}")
            return False

    async def _tls_block_permitted(
        self, source_ip: str, reason: str, duration: int, zone_opt_in: str | None
    ) -> bool:
        try:
            from ...detection.enforcement_gate import policy_for_type

            mode = policy_for_type("tls_fingerprint_blocked", severity="high")
        except Exception as gate_err:
            self._logger.debug(
                f"TLS enforcer: gate consult failed, defaulting to AUTO: {gate_err}"
            )
            mode = None

        if zone_opt_in and mode is not None and mode.value == "dry_run":
            self._logger.info(
                f"TLS enforcer: zone {zone_opt_in!r} policy is block - "
                f"enforcing for {source_ip} although the IPS gate is in dry-run"
            )
            mode = None

        if mode is not None and mode.value == "off":
            self._logger.debug(
                f"TLS enforcer: IPS_ENFORCEMENT_MODE=off — skipping block for {source_ip}"
            )
            return False

        if mode is not None and mode.value == "dry_run":
            try:
                from ...infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="threat_enforcement_dryrun",
                    username="tls_enforcer",
                    details={
                        "alert_type": "tls_fingerprint_blocked",
                        "severity": "high",
                        "would_block": {
                            "kind": "ip",
                            "ip": source_ip,
                        },
                        "duration_seconds": duration,
                        "reason": reason or "ja3_or_ja4_match",
                    },
                    severity="medium",
                )
            except Exception as audit_err:
                self._logger.debug(
                    f"TLS enforcer: dry-run audit emit failed: {audit_err}"
                )
            await self._notify_match(
                source_ip, reason, blocked=False, duration=duration
            )
            return False
        return True

    async def _skip_tls_block_for_admin(
        self, source_ip: str, reason: str, duration: int
    ) -> bool:
        if not await self._is_admin_source(source_ip):
            return False

        self._logger.warning(
            f"TLS enforcer: {source_ip} is an admin-zone device - not blocked"
        )
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="threat_enforcement_admin_skipped",
                username="tls_enforcer",
                details={
                    "alert_type": "tls_fingerprint_blocked",
                    "ip": source_ip,
                    "reason": reason or "ja3_or_ja4_match",
                },
                severity="medium",
            )
        except Exception as audit_err:  # noqa: BLE001
            self._logger.debug(f"TLS enforcer: admin-skip audit failed: {audit_err}")
        await self._notify_match(source_ip, reason, blocked=False, duration=duration)
        return True

    async def report_match(
        self, source_ip: str, reason: str = "", *, zone_id: str
    ) -> None:
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="tls_fingerprint_match_logged",
                username="tls_enforcer",
                details={
                    "source_ip": source_ip,
                    "zone_id": zone_id,
                    "reason": reason or "ja3_or_ja4_match",
                    "zone_policy": "log_only",
                },
                severity="high",
            )
        except Exception as audit_err:  # noqa: BLE001
            self._logger.debug(f"TLS enforcer: log-only audit emit failed: {audit_err}")
        await self._notify_match(
            source_ip,
            reason,
            blocked=False,
            duration=0,
            why=f"The {zone_id} zone's TLS fingerprint policy is log only.",
        )

    async def _notify_match(
        self,
        source_ip: str,
        reason: str,
        *,
        blocked: bool,
        duration: int,
        why: str | None = None,
    ) -> None:
        try:
            from ...core.database import db
            from ...infrastructure.notifications.dispatch import notify_threat

            if blocked:
                title = "Malicious TLS fingerprint blocked"
                body = (
                    f"{source_ip} matched a threat-intel fingerprint "
                    f"({reason or 'JA3/JA4 match'}) and was blocked for "
                    f"{duration}s."
                )
            else:
                title = "Malicious TLS fingerprint detected (not blocked)"
                body = (
                    f"{source_ip} matched a threat-intel fingerprint "
                    f"({reason or 'JA3/JA4 match'}). "
                    + (why or "Enforcement is in dry-run, so nothing was blocked.")
                )

            await notify_threat(
                db,
                event_key=f"tlsfp:{source_ip}",
                alert_id="tls_fingerprint",
                notification_type="security",
                title=title,
                body=body,
                severity="high",
            )
        except Exception as exc:  # noqa: BLE001
            self._logger.warning(
                f"TLS enforcer: threat notification failed for {source_ip}: {exc}"
            )

    async def unblock_ip(self, source_ip: str) -> bool:
        if not self._validate_ip(source_ip):
            self._logger.warning(f"TLS enforcer: Invalid IP for unblock: {source_ip!r}")
            return False

        if IS_WINDOWS:
            return False

        if not await self._nft_unblock(source_ip):
            return False
        self._active_rules.pop(source_ip, None)
        await self._forget_block(source_ip)
        self._logger.info(f"TLS enforcer: Unblocked {source_ip}")
        return True

    async def _persist_block(self, source_ip: str, reason: str, duration: int) -> None:
        from ...core.database import db

        try:
            await db.set(
                f"{BLOCK_ROW_PREFIX}{source_ip}",
                {
                    "ip": source_ip,
                    "reason": reason,
                    "chain": CHAIN_NAME,
                    "expires_at": (
                        datetime.now(UTC) + timedelta(seconds=duration)
                    ).isoformat(),
                    "applied_at": datetime.now(UTC).isoformat(),
                },
                expire=max(60, duration + 300),
            )
        except Exception as e:
            self._logger.warning(
                f"TLS enforcer: could not persist the block row for {source_ip}: {e}"
            )

    async def _forget_block(self, source_ip: str) -> None:
        from ...core.database import db

        try:
            await db.delete(f"{BLOCK_ROW_PREFIX}{source_ip}")
        except Exception as e:
            self._logger.debug(
                f"TLS enforcer: could not delete the block row for {source_ip}: {e}"
            )

    async def _purge_block_rows(self) -> int:
        from ...core.database import db

        purged = 0
        try:
            for ip in list((await self._block_rows()).keys()):
                await db.delete(f"{BLOCK_ROW_PREFIX}{ip}")
                purged += 1
        except Exception as e:
            self._logger.debug(f"TLS enforcer: block-row purge failed: {e}")
        if purged:
            self._logger.info(
                "TLS enforcer: cleared %d stale block row(s) after chain flush",
                purged,
            )
        return purged

    async def _block_rows(self) -> dict[str, dict]:
        from ...core.database import db

        rows: dict[str, dict] = {}
        try:
            cursor = 0
            while True:
                cursor, keys = await db.scan(
                    cursor=cursor, match=f"{BLOCK_ROW_PREFIX}*", count=100
                )
                if keys:
                    for key, data in zip(keys, await db.mget(list(keys)), strict=False):
                        if isinstance(data, dict):
                            ip = data.get("ip") or str(key)[len(BLOCK_ROW_PREFIX) :]
                            rows[str(ip)] = data
                if cursor == 0:
                    break
        except Exception as e:
            self._logger.debug(f"TLS enforcer: block-row scan failed: {e}")
        return rows

    async def _chain_blocked_ips(self) -> set[str]:
        return await self._nft_blocked_ips()

    async def reconcile_blocks(self) -> dict[str, int]:
        stats = {"expired": 0, "orphans_removed": 0, "failures": 0}

        if IS_WINDOWS:
            return stats

        try:
            rows = await self._block_rows()
            now = datetime.now(UTC)

            for ip, row in rows.items():
                raw = row.get("expires_at")
                if not raw:
                    continue
                try:
                    due = datetime.fromisoformat(str(raw))
                    if due.tzinfo is None:
                        due = due.replace(tzinfo=UTC)
                except Exception:
                    self._logger.warning(
                        f"TLS enforcer: unparseable expires_at {raw!r} for {ip}; "
                        "unblocking so a corrupt row cannot block forever"
                    )
                    due = now - timedelta(seconds=1)

                if due <= now:
                    self._logger.info(
                        "TLS enforcer: block on %s was due at %s - unblocking",
                        ip,
                        due.isoformat(),
                    )
                    try:
                        if await self.unblock_ip(ip):
                            stats["expired"] += 1
                    except Exception as e:
                        stats["failures"] += 1
                        self._logger.warning(
                            f"TLS enforcer: expiry unblock failed for {ip}: {e}"
                        )

            live = {ip for ip, row in rows.items() if row.get("expires_at")}
            live |= {_canonical_ip(ip) for ip in live}
            for ip in await self._chain_blocked_ips():
                if ip in live:
                    continue
                self._logger.warning(
                    "TLS enforcer: %s is dropped by %s with no record - reaping",
                    ip,
                    CHAIN_NAME,
                )
                try:
                    reaped = await self._nft_unblock(ip)
                    if reaped:
                        self._active_rules.pop(ip, None)
                        stats["orphans_removed"] += 1
                    else:
                        stats["failures"] += 1
                except Exception as e:
                    stats["failures"] += 1
                    self._logger.warning(
                        f"TLS enforcer: orphan reap failed for {ip}: {e}"
                    )

        except Exception as e:
            stats["failures"] += 1
            self._logger.warning(f"TLS enforcer: reconcile failed: {e}")

        if stats["expired"] or stats["orphans_removed"]:
            self._logger.info(
                "TLS enforcer reconcile: %d expired, %d orphan rule(s) removed",
                stats["expired"],
                stats["orphans_removed"],
            )
        return stats

    async def cleanup_expired(self) -> int:
        now = time.monotonic()
        expired = [
            ip for ip, rule in self._active_rules.items() if rule.expires_at <= now
        ]

        removed = 0
        for ip in expired:
            if await self.unblock_ip(ip):
                removed += 1

        if removed:
            self._logger.info(f"TLS enforcer: Cleaned up {removed} expired rules")
        return removed

    def tracked_unexpired_count(self) -> int:
        now = time.monotonic()
        return sum(rule.expires_at > now for rule in self._active_rules.values())

    def get_active_rules(self) -> list[dict]:
        now = time.monotonic()
        return [
            {
                "source_ip": rule.source_ip,
                "reason": rule.reason,
                "remaining_seconds": max(0, int(rule.expires_at - now)),
                "chain": rule.chain,
            }
            for rule in self._active_rules.values()
        ]

    async def shutdown(self) -> None:
        if IS_WINDOWS:
            return

        for ip in list(self._active_rules.keys()):
            await self.unblock_ip(ip)

        from ..netfilter import names, nft

        try:
            await nft.replace_chain(
                names.TLS_FP,
                [],
                before=nft_declare_sets().flush_set(NFT_SET_V4).flush_set(NFT_SET_V6),
            )
        except Exception as e:
            self._logger.warning(f"TLS enforcer: nft shutdown flush failed: {e}")
        self._active_rules.clear()
        self._chain_initialized = False
        self._logger.info("TLS enforcer: Shutdown complete")


tls_enforcer = TLSEnforcer()
