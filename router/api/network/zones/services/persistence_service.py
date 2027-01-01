#!/usr/bin/env python3

import asyncio
import ipaddress
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from ....core.database import db
from ....core.exceptions import NetworkError, ValidationError
from ....infrastructure.logging.logger_factory import get_module_logger
from ....infrastructure.persistence.atomic_config import write_override_atomic
from ....infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced
from ..utils import _finish_zone_write

if TYPE_CHECKING:
    from ..models import NetworkZone


def _fsync_directory(path: str, *, required: bool = False) -> None:
    if os.name != "posix":
        return
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as e:
        if required:
            raise
        get_module_logger(__name__).debug(f"fsync failed for {path}: {e}")


class PersistenceService:

    CONFIG_DIR = "/etc/gadnet/zones"

    _MIRRORED_ZONE_IDS = frozenset({"admin", "trusted", "guest", "iot", "isolation"})

    def __init__(self):
        self._logger = get_module_logger(__name__)

    @staticmethod
    def _topology_recovery_path() -> Path:
        from ....core.config import get_config

        return Path(get_config().database.DATA_DIR) / "topology-recovery.pending"

    async def topology_recovery_pending(self) -> bool:
        path = self._topology_recovery_path()
        try:
            await asyncio.to_thread(path.lstat)
        except FileNotFoundError:
            return False
        return True

    async def write_topology_recovery(self, pending: bool) -> None:
        path = self._topology_recovery_path()

        def write() -> None:
            if pending:
                write_override_atomic(path, "pending\n")
            else:
                path.unlink(missing_ok=True)
            _fsync_directory(str(path.parent), required=True)

        await asyncio.to_thread(write)
        if not pending:
            try:
                schedule_lbu_commit_debounced("topology recovery marker cleared")
            except Exception as error:
                self._logger.warning(
                    f"Could not schedule topology recovery marker overlay commit: {error}"
                )

    @staticmethod
    def _lan_bridge() -> str:
        try:
            from ....core.config import get_config

            return str(get_config().network.ROUTER_INTERFACE)
        except Exception:  # noqa: BLE001
            from ....core.config import _get_system_value

            return str(_get_system_value("ROUTER_INTERFACE", "br-lan"))

    async def save_zone_config(self, zone: "NetworkZone") -> None:
        temp_file = None
        try:
            os.makedirs(self.CONFIG_DIR, exist_ok=True)

            config_file = f"{self.CONFIG_DIR}/{zone.zone_id}.json"

            zone_data = zone.model_dump(exclude={"device_count"})

            zone_data["created_at"] = zone.created_at.isoformat()
            zone_data["last_modified"] = zone.last_modified.isoformat()

            temp_file = f"{config_file}.tmp"
            with open(temp_file, "w") as f:
                json.dump(zone_data, f, indent=2)
                f.flush()
                os.fsync(f.fileno())

            os.replace(temp_file, config_file)
            _fsync_directory(self.CONFIG_DIR)

            os.chmod(config_file, 0o640)

            schedule_lbu_commit_debounced("zone config write")

            self._logger.info(f"Saved zone config: {config_file}")

        except Exception as e:
            self._logger.error(f"Failed to save zone config for {zone.zone_id}: {e}")
            if temp_file and os.path.exists(temp_file):
                try:
                    os.remove(temp_file)
                except OSError as cleanup_error:
                    self._logger.debug(f"Failed to clean up temp file: {cleanup_error}")
            raise NetworkError(f"Zone config save failed: {e}")

    async def load_zone_configs(self) -> dict[str, "NetworkZone"]:
        from ..models import NetworkZone

        try:
            if not os.path.exists(self.CONFIG_DIR):
                self._logger.info(f"Zone config directory not found: {self.CONFIG_DIR}")
                return {}

            zones = {}

            for filename in os.listdir(self.CONFIG_DIR):
                if not filename.endswith(".json"):
                    continue

                if ".." in filename or os.sep in filename or "/" in filename:
                    self._logger.warning(
                        f"Skipping suspicious filename (path traversal attempt?): {filename}"
                    )
                    continue

                config_file = os.path.join(self.CONFIG_DIR, filename)

                resolved_path = os.path.realpath(config_file)
                if not resolved_path.startswith(
                    os.path.realpath(self.CONFIG_DIR) + os.sep
                ):
                    self._logger.warning(
                        f"Skipping file outside config directory: {config_file}"
                    )
                    continue

                zone_id = filename.replace(".json", "")

                try:
                    with open(config_file) as f:
                        zone_data = json.load(f)

                    if "created_at" in zone_data:
                        zone_data["created_at"] = datetime.fromisoformat(
                            zone_data["created_at"]
                        )
                    if "last_modified" in zone_data:
                        zone_data["last_modified"] = datetime.fromisoformat(
                            zone_data["last_modified"]
                        )

                    zone = NetworkZone(**zone_data)
                    zones[zone_id] = zone

                    self._logger.info(
                        f"Loaded zone config: {zone.zone_name} from {config_file}"
                    )

                except json.JSONDecodeError as e:
                    self._logger.error(f"Corrupt JSON in {config_file}: {e}")
                except Exception as e:
                    self._logger.error(f"Failed to load zone config {config_file}: {e}")

            self._logger.info(f"Loaded {len(zones)} zone(s) from config files")
            return zones

        except Exception as e:
            self._logger.error(f"Error loading zone configs: {e}")
            return {}

    async def delete_zone_config(self, zone_id: str) -> None:
        try:
            if (
                ".." in zone_id
                or os.sep in zone_id
                or "/" in zone_id
                or "\\" in zone_id
            ):
                self._logger.warning(
                    f"Path traversal attempt in delete_zone_config: {zone_id}"
                )
                raise ValidationError(
                    "Invalid zone_id: contains path traversal characters"
                )

            config_file = os.path.join(self.CONFIG_DIR, f"{zone_id}.json")

            resolved_path = os.path.realpath(config_file)
            if not resolved_path.startswith(os.path.realpath(self.CONFIG_DIR) + os.sep):
                self._logger.warning(
                    f"Path escape attempt in delete_zone_config: {zone_id} -> {resolved_path}"
                )
                raise ValidationError(
                    "Invalid zone_id: resolved path outside config directory"
                )

            if not os.path.exists(config_file):
                self._logger.warning(
                    f"Zone config not found (already deleted?): {config_file}"
                )
                return

            timestamp = int(datetime.now(UTC).timestamp())
            backup_file = f"{config_file}.deleted-{timestamp}"
            os.rename(config_file, backup_file)

            self._logger.info(
                f"Deleted zone config: {config_file} (backup: {backup_file})"
            )

        except (ValidationError, NetworkError):
            raise
        except Exception as e:
            self._logger.error(f"Failed to delete zone config for {zone_id}: {e}")
            raise NetworkError(f"Zone config deletion failed: {e}")

    async def sync_zone_to_file_and_redis(self, zone: "NetworkZone") -> None:
        try:
            await self.save_zone_config(zone)

            zone_key = f"network_zone:{zone.zone_id}"
            if await db.set(zone_key, zone.model_dump()) is not True:
                raise NetworkError(
                    f"Zone database write unconfirmed for {zone.zone_id}"
                )
            await db.sadd("index:network_zone", zone_key)
            await self._persist_subnet_to_system_conf(zone)

            self._logger.debug(f"Zone {zone.zone_id} persisted to file and Redis")

        except Exception as e:
            self._logger.error(f"Failed to sync zone {zone.zone_id}: {e}")
            raise

    async def _persist_subnet_to_system_conf(self, zone: "NetworkZone") -> None:
        from ....core.config import _set_system_values

        try:
            net = ipaddress.IPv4Network(zone.subnet, strict=False)
        except (ValueError, TypeError) as exc:
            self._logger.warning(
                f"Skipping system.conf mirror for {zone.zone_id}: "
                f"invalid IPv4 subnet {zone.subnet!r} ({exc})"
            )
            return

        first_host = next(iter(net.hosts()), net.network_address + 1)
        gateway = str(first_host)
        subnet_str = str(net)

        on_lan_bridge = zone.bridge_name == self._lan_bridge()
        zone_id = zone.zone_id
        if on_lan_bridge and zone_id in {"default", "trusted"}:
            writes = {"ROUTER_IP": gateway, "ROUTER_SUBNET": subnet_str}
        elif not on_lan_bridge and zone_id in self._MIRRORED_ZONE_IDS:
            prefix = zone_id.upper()
            writes = {f"{prefix}_SUBNET": subnet_str, f"{prefix}_GATEWAY": gateway}
        else:
            return

        try:
            await _finish_zone_write(asyncio.to_thread(_set_system_values, writes))
        except FileNotFoundError:
            self._logger.debug(
                "system.conf not present (dev host?); skipping subnet mirror"
            )
            return
        try:
            schedule_lbu_commit_debounced("system.conf subnet mirror")
        except Exception as exc:
            self._logger.warning(
                f"Could not schedule system.conf overlay commit: {exc}"
            )


__all__ = ["PersistenceService"]
