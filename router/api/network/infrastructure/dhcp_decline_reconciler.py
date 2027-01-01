from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass
from datetime import datetime

from ...core.config import _get_system_value
from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger


@dataclass
class _Lease:
    mac: str
    ip: str
    client_id: str | None


class DHCPDeclineReconciler:

    DEFAULT_INTERVAL_SECONDS = 15

    DEFAULT_GRACE_SECONDS = 1200

    def __init__(
        self,
        leases_path: str | None = None,
        interval_seconds: int | None = None,
    ) -> None:
        self._logger = get_module_logger(__name__)
        self._leases_path = leases_path
        self._interval = interval_seconds or self.DEFAULT_INTERVAL_SECONDS

    async def start(self) -> None:
        self._logger.info(
            f"DHCP-DECLINE: starting reconciler loop (interval={self._interval}s, "
            f"leases={self._lease_paths()})"
        )
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                self._logger.info("DHCP-DECLINE: reconciler cancelled")
                raise
            except Exception as e:
                self._logger.warning(f"DHCP-DECLINE: run_once error: {e}")
            await asyncio.sleep(self._interval)

    async def run_once(self) -> int:
        reservations = await self._load_reservations()
        if not reservations:
            return 0

        lease_index = await self._read_lease_file()
        if lease_index is None:
            return 0

        invalidated = 0
        for cert_serial, data in reservations.items():
            reserved_ip = data.get("ip_address")
            mac = (data.get("mac_address") or "").lower().strip()
            if not reserved_ip or not mac:
                continue

            mac_leases = lease_index.get(mac, [])
            if not mac_leases:
                continue

            if any(lease.ip == reserved_ip for lease in mac_leases):
                continue

            live_ips = ",".join(lease.ip for lease in mac_leases)
            age = self._reservation_age_seconds(data)
            if age is not None and age < self._grace_seconds():
                self._logger.debug(
                    f"DHCP-DECLINE: mac={mac} cert={cert_serial[:16]}… reserved "
                    f"{reserved_ip} but dnsmasq serves {live_ips}; reservation is "
                    f"{age:.0f}s old (< {self._grace_seconds()}s grace) - the lease "
                    "predates it, waiting for the device to renew"
                )
                continue

            self._logger.warning(
                f"DHCP-DECLINE: mac={mac} cert={cert_serial[:16]}… reserved "
                f"{reserved_ip} but dnsmasq serves {live_ips}; "
                "invalidating reservation and bumping rotation nonce"
            )
            try:
                await self._invalidate_reservation(cert_serial, reserved_ip)
                invalidated += 1
            except Exception as e:
                self._logger.error(
                    f"DHCP-DECLINE: failed to invalidate cert={cert_serial[:16]}…: {e}"
                )

        if invalidated:
            self._logger.info(
                f"DHCP-DECLINE: pass complete, invalidated {invalidated} reservation(s)"
            )
        return invalidated

    def _grace_seconds(self) -> int:
        try:
            return max(
                0,
                int(
                    _get_system_value(
                        "DHCP_DECLINE_RECONCILE_GRACE_SECONDS",
                        self.DEFAULT_GRACE_SECONDS,
                        int,
                    )
                ),
            )
        except (TypeError, ValueError):
            return self.DEFAULT_GRACE_SECONDS

    @staticmethod
    def _reservation_age_seconds(data: dict) -> float | None:
        newest: float | None = None
        for field in ("reserved_at", "mac_reconciled_at"):
            raw = data.get(field)
            if not raw:
                continue
            try:
                ts = datetime.fromisoformat(str(raw)).timestamp()
            except (TypeError, ValueError):
                continue
            newest = ts if newest is None else max(newest, ts)
        if newest is None:
            return None
        return max(0.0, time.time() - newest)

    async def _load_reservations(self) -> dict[str, dict]:
        out: dict[str, dict] = {}
        cursor = 0
        while True:
            cursor, keys = await db.scan(cursor, match="admin_static_ip:*", count=200)
            for key in keys:
                data = await db.get(key)
                if not isinstance(data, dict):
                    continue
                _, _, cert_serial = key.partition(":")
                if cert_serial:
                    out[cert_serial] = data
            if cursor == 0:
                break
        return out

    def _lease_paths(self) -> tuple[str, ...]:
        from .lease_lookup import lease_file_candidates

        return (self._leases_path,) if self._leases_path else lease_file_candidates()

    async def _live_lease_paths(self) -> tuple[str, ...]:
        paths = self._lease_paths()
        if self._leases_path:
            return paths
        try:
            from ...core.admin_state import is_admin_configured

            admin = await is_admin_configured()
        except Exception:  # noqa: BLE001
            return paths
        if not admin:
            return paths
        return tuple(p for p in paths if "gadnet-setup" not in os.path.basename(p))

    async def _read_lease_file(self) -> dict[str, list[_Lease]] | None:
        from ...core.config import get_config
        from .lease_lookup import read_lease_file

        try:
            max_age = float(get_config().network.DHCP_LEASE_CACHE_SECONDS)
        except Exception:  # noqa: BLE001
            max_age = 0.0

        index: dict[str, list[_Lease]] = {}
        saw_any = False
        for path in await self._live_lease_paths():
            entries = await read_lease_file(path, max_age=max_age)
            if entries is None:
                continue
            saw_any = True
            for entry in entries:
                index.setdefault(entry.mac, []).append(
                    _Lease(mac=entry.mac, ip=entry.ip, client_id=entry.client_id)
                )
        if not saw_any:
            self._logger.debug(
                f"DHCP-DECLINE: no readable lease file among {self._lease_paths()}"
            )
        return index

    async def invalidate_on_decline(self, mac: str, declined_ip: str) -> bool:
        mac_lc = (mac or "").lower().strip()
        if not mac_lc or not declined_ip:
            return False
        reservations = await self._load_reservations()
        for cert_serial, data in reservations.items():
            res_mac = (data.get("mac_address") or "").lower().strip()
            res_ip = data.get("ip_address")
            if res_mac == mac_lc and res_ip == declined_ip:
                self._logger.warning(
                    f"DHCP-DECLINE: synchronous invalidation mac={mac_lc} "
                    f"ip={declined_ip} cert={cert_serial[:16]}…"
                )
                try:
                    await self._invalidate_reservation(cert_serial, declined_ip)
                    return True
                except Exception as e:
                    self._logger.error(
                        f"DHCP-DECLINE: targeted invalidation failed for "
                        f"cert={cert_serial[:16]}…: {e}"
                    )
                    return False
        return False

    async def _invalidate_reservation(self, cert_serial: str, reserved_ip: str) -> None:
        prefix_admin = "admin_static_ip"
        prefix_ip_cert = "static_ip_cert"
        prefix_ip_binding = "ip_cert_binding"
        prefix_nonce = "decline_nonce"

        await db.delete(f"{prefix_admin}:{cert_serial}")
        await db.delete(f"{prefix_ip_cert}:{reserved_ip}")
        await db.delete(f"{prefix_ip_binding}:{reserved_ip}")

        nonce_key = f"{prefix_nonce}:{cert_serial}"
        current = await db.get(nonce_key)
        try:
            next_val = int(current) + 1 if current is not None else 1
        except (TypeError, ValueError):
            next_val = 1
        await db.set(nonce_key, next_val)
