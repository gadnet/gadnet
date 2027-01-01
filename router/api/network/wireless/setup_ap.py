#!/usr/bin/env python3

import asyncio
import contextlib
import ipaddress
import os
import secrets
import subprocess
import tempfile
import time
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from itertools import pairwise
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any

import qrcode
from cryptography import x509

from ...auth.models import QRSetupRequest
from ...auth.security_lock import security_lock
from ...auth.services.admin_authenticator import (
    AUTHENTICATOR_KINDS,
    admin_authenticator_kind,
)
from ...certificates import get_internal_ca_manager
from ...certificates.manager import router_server_san_domains
from ...core.config import (
    IS_DEVELOPMENT,
    IS_WINDOWS,
    _data_subpath,
    _get_system_value,
    router_hostname,
)
from ...core.database import db
from ...core.db_utils.constants import mac_from_cert_binding_key
from ...core.exceptions import NetworkError
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.correlation import correlation_id_var
from ...infrastructure.system.privileged import (
    priv_chmod_async,
    priv_chown_async,
    priv_command_argv,
    priv_copy_async,
    priv_kill_async,
    priv_read_async,
    priv_remove_async,
    priv_write_async,
)
from ...infrastructure.system.subprocess_manager import run_command_with_timeout
from ...infrastructure.tasks import spawn_bg
from ..infrastructure.dnsmasq_lock import (
    dnsmasq_service_lock,
    note_dnsmasq_restarted,
)
from . import setup_ap_nft

if TYPE_CHECKING:
    from ..zones.manager import ZoneManager

_audit_silent_logger = get_module_logger(__name__)

_BACKGROUND_TASKS: set[asyncio.Task] = set()
_ZONE_TRANSITION_KEY = "setup:zones_creating"


class APStatus(Enum):

    STOPPED = "stopped"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    ERROR = "error"


@dataclass
class SetupAPInfo:

    ssid: str
    password: str
    ip_address: str
    status: APStatus
    started_at: datetime | None = None
    expires_at: datetime | None = None
    interface: str = "wlan0"
    channel: int = 6
    setup_id: str | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["status"] = self.status.value
        if self.started_at:
            data["started_at"] = self.started_at.isoformat()
        if self.expires_at:
            data["expires_at"] = self.expires_at.isoformat()
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "SetupAPInfo":
        data = data.copy()
        if "status" in data:
            data["status"] = APStatus(data["status"])
        if "started_at" in data and isinstance(data["started_at"], str):
            data["started_at"] = datetime.fromisoformat(data["started_at"])
        if "expires_at" in data and isinstance(data["expires_at"], str):
            data["expires_at"] = datetime.fromisoformat(data["expires_at"])
        return cls(**data)


SETUP_AP_DHCP_START = _get_system_value("SETUP_AP_DHCP_START", "192.168.100.10")
SETUP_AP_DHCP_END = _get_system_value("SETUP_AP_DHCP_END", "192.168.100.50")


_FIRST_RUN_REQUEST_TTL_HOURS_DEFAULT = 24


def first_run_setup_request_ttl_seconds() -> int:
    try:
        hours = int(
            _get_system_value(
                "SETUP_FIRST_RUN_REQUEST_TTL_HOURS",
                _FIRST_RUN_REQUEST_TTL_HOURS_DEFAULT,
                int,
            )
        )
    except (TypeError, ValueError):
        hours = _FIRST_RUN_REQUEST_TTL_HOURS_DEFAULT
    return max(1, hours) * 3600


_SETUP_COMPLETE_FLAG = "/etc/gadnet/.setup-complete"
_PRE_ADMIN_DNSMASQ_PIDFILE = "/var/run/dnsmasq-gadnet-setup.pid"
_PRE_ADMIN_DNSMASQ_CONFIG = "/etc/dnsmasq-gadnet-setup.conf"

_FORWARD_DELETE_MAX_PASSES = 10


def _setup_lan_input_ports() -> list[tuple[str, str]]:
    return [
        ("8443", "tcp"),
        (str(_get_system_value("CERT_PROBE_PORT", "8444")), "tcp"),
        ("80", "tcp"),
        ("53", "udp"),
        ("53", "tcp"),
        ("67:68", "udp"),
    ]


@contextlib.contextmanager
def _setup_private_file(path: Path) -> Iterator[IO[bytes]]:
    temporary = tempfile.NamedTemporaryFile(
        dir=path.parent, prefix=".setup-", delete=False
    )
    try:
        with temporary as output:
            yield output.file
        os.replace(temporary.name, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary.name)


def is_pre_admin_dnsmasq_active() -> bool:
    if not os.path.exists(_SETUP_COMPLETE_FLAG):
        return True
    try:
        with open(_PRE_ADMIN_DNSMASQ_PIDFILE) as f:
            pid = int(f.read().strip())
    except (OSError, ValueError):
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _channel_usage_ratios(survey: str) -> dict[int, float]:
    channels: dict[int, float] = {}
    channel = None
    active_time = 0
    for raw in survey.splitlines():
        line = raw.strip()
        if "frequency:" in line:
            channel = None
            active_time = 0
            try:
                freq = int(line.split()[1])
            except (IndexError, ValueError):
                continue
            if 2412 <= freq <= 2462 and (freq - 2407) % 5 == 0:
                channel = (freq - 2407) // 5
        elif channel is not None and "channel active time:" in line:
            try:
                active_time = int(line.split()[3])
            except (IndexError, ValueError):
                active_time = 0
        elif channel is not None and "channel busy time:" in line:
            try:
                busy_time = int(line.split()[3])
                if active_time > 0:
                    channels[channel] = busy_time / active_time
            except (IndexError, ValueError):
                pass
            channel = None
    return channels


class SetupAPManager:

    def __init__(self):
        self._setup_iptables_lock = asyncio.Lock()
        self._dnsmasq_handoff_lock = asyncio.Lock()
        self._dnsmasq_state_dir = Path(_data_subpath(""))
        self.ap_info: SetupAPInfo | None = None
        self.ap_process: asyncio.subprocess.Process | None = (
            None  # pylint: disable=no-member
        )
        self.monitor_task: asyncio.Task | None = None
        self.pin_rotation_task: asyncio.Task | None = None

        self._lbu_defer_depth = 0
        self._lbu_commit_pending: str | None = None

        self.setup_ap_mode = _get_system_value("SETUP_AP_MODE", "bridged")
        router_ip = _get_system_value("ROUTER_IP", "192.168.1.1")
        if self.setup_ap_mode == "bridged":
            self.setup_ip = router_ip
            self.setup_network = _get_system_value("ROUTER_SUBNET", "192.168.1.0/24")
        else:
            self.setup_ip = _get_system_value("SETUP_AP_IP", "192.168.100.1")
            self.setup_network = _get_system_value(
                "SETUP_AP_SUBNET", "192.168.100.0/24"
            )
        self.setup_interface = None

        self._load_timeouts()

        if IS_WINDOWS or IS_DEVELOPMENT:
            self._skip_system_ops = True
            self.scripts_dir = Path("./scripts/network")
            self.config_dir = Path("./config")
            self.hostapd_config_path = Path("./config/hostapd-setup.conf")
        else:
            self._skip_system_ops = False
            self.scripts_dir = Path("/opt/gadnet/scripts/network")
            self.config_dir = Path("/etc/gadnet")
            self.hostapd_config_path = Path("/etc/hostapd/hostapd-setup.conf")

        self.dnsmasq_setup_config = self.config_dir / "dnsmasq-setup.conf"

        self.setup_ap_cert_path = self.config_dir / "certs" / "setup-ap.pem"
        self.setup_ap_key_path = self.config_dir / "certs" / "setup-ap.key"

        self.config_dir.mkdir(parents=True, exist_ok=True)

        self._lan_setup_interface: str | None = None

        self.admin_configured_key = "system:admin_configured"
        self.setup_ap_info_key = "system:setup_ap_info"
        self.setup_ap_status_key = "system:setup_ap_status"

    def _load_timeouts(self) -> None:
        defaults = {
            "SETUP_AP_AUTO_SHUTDOWN": 1800,
            "WIFI_CONTROL_READY_WAIT": 10,
            "SETUP_AP_RETRY_ATTEMPTS": 3,
            "SETUP_AP_RETRY_DELAY": 5,
        }

        config_file = Path("/etc/gadnet/wifi-timeouts.conf")
        timeouts = defaults.copy()

        try:
            with open(config_file) as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("#") or not line or "=" not in line:
                        continue
                    key, value = line.split("=", 1)
                    key = key.strip()
                    value = value.strip()
                    if key in defaults:
                        try:
                            timeouts[key] = int(value)
                        except ValueError:
                            get_module_logger(__name__).warning(
                                f"Invalid timeout value for {key}: {value}, using default"
                            )
        except FileNotFoundError:
            pass
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Failed to load WiFi timeouts config: {e}, using defaults"
            )

        self.setup_timeout_minutes = timeouts["SETUP_AP_AUTO_SHUTDOWN"] // 60
        self.wifi_control_ready_wait = timeouts["WIFI_CONTROL_READY_WAIT"]
        self.setup_ap_retry_attempts = timeouts["SETUP_AP_RETRY_ATTEMPTS"]
        self.setup_ap_retry_delay = timeouts["SETUP_AP_RETRY_DELAY"]

    @staticmethod
    async def _check_setup_ap_doas() -> None:
        import shutil

        logger = get_module_logger(__name__)
        if not shutil.which("doas"):
            logger.critical(
                "doas is required for Setup AP network operations. "
                "See /etc/gadnet/docs/doas-setup.md."
            )
            raise NetworkError("doas not available - cannot manage Setup AP")
        if not Path("/etc/doas.conf").exists():
            logger.critical(
                "/etc/doas.conf is required for Setup AP. "
                "See /etc/gadnet/docs/doas-setup.md."
            )
            raise NetworkError("/etc/doas.conf not found - cannot manage Setup AP")

        try:
            returncode, stdout, stderr = await run_command_with_timeout(
                ["doas", "/bin/ls", "/etc/hostname"], timeout=5.0
            )
            if returncode == 0:
                logger.debug("doas is working correctly for gadnet user")
            else:
                logger.warning(
                    "doas test failed (code=%s, stdout=%s, stderr=%s). Setup AP may fail.",
                    returncode,
                    stdout.decode(errors="replace"),
                    stderr.decode(errors="replace"),
                )
        except TimeoutError:
            logger.warning("doas test command timed out. Setup AP may fail.")
        except Exception as exc:
            logger.warning(f"Could not test doas: {exc}. Setup AP may fail.")

    @staticmethod
    async def _load_setup_ap_wifi_driver() -> None:
        logger = get_module_logger(__name__)
        firmware_path = Path("/lib/firmware/brcm")
        if not firmware_path.exists() or not any(firmware_path.glob("brcmfmac43455*")):
            logger.warning("WiFi firmware missing, attempting install...")
            await run_command_with_timeout(
                [
                    "doas",
                    "/sbin/apk",
                    "add",
                    "--no-cache",
                    "linux-firmware-brcm",
                ],
                timeout=30.0,
            )

        modprobe_rc, _, modprobe_stderr = await run_command_with_timeout(
            ["doas", "/sbin/modprobe", "brcmfmac"],
            timeout=5.0,
        )
        if modprobe_rc != 0:
            logger.warning(
                f"modprobe brcmfmac failed: {modprobe_stderr.decode(errors='replace') if modprobe_stderr else 'unknown'}"
            )
        await run_command_with_timeout(
            ["doas", "/sbin/udevadm", "trigger", "--subsystem-match=net"],
            timeout=5.0,
        )
        await run_command_with_timeout(
            ["doas", "/sbin/udevadm", "settle", "--timeout=5"],
            timeout=10.0,
        )

        await run_command_with_timeout(
            ["doas", "/usr/sbin/iw", "reg", "set", "PL"],
            timeout=5.0,
        )

    def _setup_interface_present(self) -> bool:
        return bool(
            self.setup_interface
            and os.path.exists(f"/sys/class/net/{self.setup_interface}")
        )

    async def _detect_setup_interface(self) -> str | None:
        return await asyncio.to_thread(self._detect_wireless_interface, quick=True)

    async def _discover_startup_wireless_interface(self) -> None:
        logger = get_module_logger(__name__)
        self.setup_interface = await self._detect_setup_interface()
        if not self._setup_interface_present():
            logger.info("Wireless interface not found, loading driver...")
            try:
                await self._load_setup_ap_wifi_driver()
                for attempt in range(100):
                    self.setup_interface = await self._detect_setup_interface()
                    if self._setup_interface_present():
                        logger.info(f"WiFi interface appeared after {attempt * 100}ms")
                        break
                    await asyncio.sleep(0.1)
                else:
                    self.setup_interface = None
            except (OSError, subprocess.SubprocessError) as exc:
                logger.warning(f"Failed to load WiFi driver: {exc}")

        if self._setup_interface_present():
            logger.info(f"Wireless interface ready: {self.setup_interface}")
        else:
            logger.warning(
                "No wireless interface available. Setup AP will not be available."
            )
            self.setup_interface = None

    async def _restore_setup_ap_info(self) -> None:
        logger = get_module_logger(__name__)
        ap_data = await db.get(self.setup_ap_info_key)
        if ap_data:
            try:
                self.ap_info = SetupAPInfo.from_dict(ap_data)
                logger.info(f"Loaded existing Setup AP info: {self.ap_info.ssid}")
            except Exception as e:
                logger.warning(f"Failed to load Setup AP info: {e}")
                self.ap_info = None

    async def initialize(self) -> None:
        logger = get_module_logger(__name__)
        logger.info("Initializing Setup AP Manager...")
        try:
            await self._check_setup_ap_doas()
            self.scripts_dir.mkdir(parents=True, exist_ok=True)
            self.config_dir.mkdir(parents=True, exist_ok=True)

            from .wifi_state_manager import get_wifi_manager

            self.wifi_manager = await get_wifi_manager()
            await self._discover_startup_wireless_interface()
            await self._restore_setup_ap_info()
            logger.info("Setup AP Manager initialized")
        except Exception as exc:
            logger.error(f"Failed to initialize Setup AP Manager: {exc}")
            raise NetworkError(f"Setup AP initialization failed: {exc}")

    def _detect_wireless_interface(self, quick: bool = False) -> str | None:
        logger = get_module_logger(__name__)
        try:
            if self._wireless_sysfs_present("wlan0"):
                logger.info("Wireless interface detected: wlan0 (presence only)")
                return "wlan0"

            try:
                interface = self._find_sysfs_wireless_interface()
            except FileNotFoundError as exc:
                _audit_silent_logger.debug(
                    "Wi-Fi sysfs directory missing during initial probe", exc_info=exc
                )
                interface = None
            if interface:
                return interface

            interface = self._detect_wireless_with_iw(quick)
            if interface:
                return interface

            interface = self._find_sysfs_wireless_interface()
            if interface:
                return interface
        except FileNotFoundError:
            logger.warning("Wireless device path disappeared, retrying sysfs lookup")
            try:
                interface = self._find_sysfs_wireless_interface()
                if interface:
                    return interface
            except Exception as exc:
                _audit_silent_logger.debug("Wi-Fi sysfs fallback failed", exc_info=exc)
        except Exception as exc:
            logger.error(f"Wireless interface detection failed: {exc}")

        if quick:
            logger.debug("Quick mode: no wireless interface detected")
            return None
        logger.warning(
            "No wireless interface detected, defaulting to wlan0. "
            "Check available interfaces with: ip link show"
        )
        return "wlan0"

    @staticmethod
    def _wireless_sysfs_present(interface: str) -> bool:
        path = f"/sys/class/net/{interface}"
        return os.path.exists(f"{path}/wireless") or os.path.exists(f"{path}/phy80211")

    def _find_sysfs_wireless_interface(self) -> str | None:
        for interface in os.listdir("/sys/class/net"):
            if interface.startswith("wl") and self._wireless_sysfs_present(interface):
                get_module_logger(__name__).info(
                    f"Wireless interface detected: {interface} (presence only)"
                )
                return interface
        return None

    @staticmethod
    def _detect_wireless_with_iw(quick: bool) -> str | None:
        logger = get_module_logger(__name__)
        max_retries = 1 if quick else 3
        retry_delay = 2
        for retry in range(max_retries):
            for iw_path in ("/usr/sbin/iw", "/sbin/iw"):
                try:
                    result = subprocess.run(
                        ["doas", iw_path, "dev"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    if result.returncode != 0:
                        continue
                    for line in result.stdout.split("\n"):
                        if "Interface" in line:
                            parts = line.split()
                            if len(parts) >= 2 and parts[1].startswith("wl"):
                                logger.info(
                                    f"Detected wireless interface: {parts[1]} (using {iw_path})"
                                )
                                return parts[1]
                except FileNotFoundError:
                    continue
                except Exception as exc:
                    logger.debug(f"iw detection attempt failed with {iw_path}: {exc}")
            if retry < max_retries - 1:
                logger.debug(
                    f"No wireless interface detected, retrying in {retry_delay}s "
                    f"(attempt {retry + 1}/{max_retries})"
                )
                time.sleep(retry_delay)
        return None

    async def _find_best_channel(self, interface: str) -> int:
        try:
            proc = await asyncio.create_subprocess_exec(
                "doas",
                "/usr/sbin/iw",
                "dev",
                interface,
                "survey",
                "dump",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_bytes, _stderr_bytes = await asyncio.wait_for(
                    proc.communicate(), timeout=10
                )
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()
                get_module_logger(__name__).warning(
                    "Channel survey timed out, using default channel 6"
                )
                return 6

            if proc.returncode != 0:
                get_module_logger(__name__).debug(
                    "Survey dump failed, using default channel 6"
                )
                return 6

            stdout_text = stdout_bytes.decode("utf-8", errors="replace")

            channels = _channel_usage_ratios(stdout_text)

            if not channels:
                get_module_logger(__name__).debug(
                    "No channel usage data available, using default channel 6"
                )
                return 6

            best_channel = min(channels, key=channels.__getitem__)
            best_ratio = channels[best_channel]
            get_module_logger(__name__).info(
                f"Auto-selected WiFi channel {best_channel} (usage: {best_ratio:.1%})"
            )
            get_module_logger(__name__).debug(f"Channel usage data: {channels}")
            return best_channel

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Channel auto-selection failed: {e}, using default channel 6"
            )
            return 6

    async def _issue_setup_ap_certificate(self, cert_manager) -> dict[str, Any]:
        from ...certificates.internal_ca import SETUP_AP_CERT_TYPE
        from ...core.config import get_config

        config = get_config()
        san_ips = [self.setup_ip, config.network.SETUP_AP_IP]
        lan_ip = await self._detect_lan_ip()
        if lan_ip and lan_ip not in san_ips:
            san_ips.append(lan_ip)

        hostname = config.pwa.RP_ID
        hostname_short = hostname.split(".")[0]
        san_domains = {
            f"setup.{hostname}",
            f"*.setup.{hostname}",
            f"admin.{hostname}",
            f"setup.{hostname_short}",
            f"admin.{hostname_short}",
            hostname,
            hostname_short,
        }
        return await cert_manager.generate_server_certificate(
            common_name=f"setup.{hostname}",
            san_domains=list(san_domains),
            san_ips=san_ips,
            validity_days=7,
            certificate_type=SETUP_AP_CERT_TYPE,
        )

    async def _write_setup_ap_certificate(self, result: dict[str, Any]) -> None:
        logger = get_module_logger(__name__)
        for path, key, mode in (
            (self.setup_ap_cert_path, "certificate", "644"),
            (self.setup_ap_key_path, "private_key", "640"),
        ):
            logger.debug(f"Writing {key} to {path} via gadnet-priv")
            await priv_write_async(
                str(path),
                result[key].encode(),
                mode=mode,
                owner="root:gadnet",
                timeout=10.0,
            )

    async def _log_setup_ap_certificate_chain(self) -> None:
        logger = get_module_logger(__name__)
        try:
            saved_cert_data = await priv_read_async(
                str(self.setup_ap_cert_path), timeout=5.0
            )
        except Exception as exc:
            logger.warning(
                f"Chain verification: Could not read certificate file: {exc}"
            )
            return

        try:
            cert_count = saved_cert_data.count(b"-----BEGIN CERTIFICATE-----")
            logger.info(f"Chain verification: {cert_count} certificate(s) in file")
            if cert_count < 2:
                logger.warning(
                    "Chain verification: Intermediate CA may be missing. "
                    "Android requires the server certificate and Intermediate CA."
                )
            else:
                logger.info(
                    "Chain verification: Full chain present (Server + Intermediate CA)"
                )

            for i, block in enumerate(
                saved_cert_data.split(b"-----END CERTIFICATE-----")
            ):
                if b"-----BEGIN CERTIFICATE-----" not in block:
                    continue
                try:
                    cert = x509.load_pem_x509_certificate(
                        block + b"-----END CERTIFICATE-----"
                    )
                    is_ca = False
                    try:
                        constraints = cert.extensions.get_extension_for_oid(
                            x509.oid.ExtensionOID.BASIC_CONSTRAINTS
                        )
                        is_ca = constraints.value.ca
                    except x509.ExtensionNotFound as exc:
                        _audit_silent_logger.debug(
                            f"silent_except: {type(exc).__name__}: {exc!r}"
                        )
                    cert_type = "CA Certificate" if is_ca else "Server Certificate"
                    logger.info(
                        f"Chain[{i}]: {cert_type}, subject={cert.subject.rfc4514_string()}, "
                        f"issuer={cert.issuer.rfc4514_string()}"
                    )
                except Exception as exc:
                    logger.warning(f"Chain[{i}]: Failed to parse: {exc}")
        except Exception as exc:
            logger.warning(f"Chain verification failed: {exc}")

    async def _generate_setup_ap_certificate(self) -> bool:
        logger = get_module_logger(__name__)
        try:
            logger.info("Generating HTTPS certificate for Setup AP")
            (self.config_dir / "certs").mkdir(parents=True, exist_ok=True)
            cert_manager = get_internal_ca_manager()
            logger.info(f"CA Infrastructure Status: {cert_manager.ca_dir}")
            for label, path in (
                ("Root CA cert", cert_manager.root_ca_cert),
                ("Root CA key", cert_manager.root_ca_key),
                ("Intermediate CA cert", cert_manager.intermediate_ca_cert),
                ("Intermediate CA key", cert_manager.intermediate_ca_key),
            ):
                logger.info(f"  {label}: {path} (exists: {path.exists()})")

            if not hasattr(cert_manager, "generate_server_certificate"):
                logger.error(
                    f"Certificate manager {type(cert_manager).__name__} "
                    "does not provide generate_server_certificate"
                )
                return await self._fallback_to_main_certificate()

            result = await self._issue_setup_ap_certificate(cert_manager)
            if not result.get("success"):
                logger.error(
                    f"Failed to generate Setup AP certificate: {result.get('errors', ['Unknown error'])}"
                )
                return await self._fallback_to_main_certificate()

            await self._write_setup_ap_certificate(result)
            logger.info(
                f"Setup AP certificate generated: {self.setup_ap_cert_path}, "
                f"expires: {result.get('expiry_date', 'unknown')}"
            )
            await self._log_setup_ap_certificate_chain()

            await self._regenerate_server_cert_if_self_signed(cert_manager)
            await self._persist_ca_to_lbu()
            return True

        except Exception as exc:
            logger.error(f"Failed to generate Setup AP certificate: {exc}")
            return await self._fallback_to_main_certificate()

    async def _regenerate_server_cert_if_self_signed(self, cert_manager) -> bool:
        try:
            from ...core.config import get_config

            config = get_config()

            server_cert_path = Path(config.security.SERVER_CERT_PATH)
            server_key_path = Path(config.security.SERVER_KEY_PATH)

            generation_reason = await asyncio.to_thread(
                self._server_certificate_generation_reason, server_cert_path
            )
            if generation_reason is None:
                get_module_logger(__name__).debug(
                    "server.pem chains to the current CA - no regeneration needed"
                )
                return True

            get_module_logger(__name__).info(
                "Generating server.pem: %s", generation_reason
            )
            router_ip = getattr(config.network, "ROUTER_IP", "192.168.1.1")
            setup_ap_ip = getattr(config.network, "SETUP_AP_IP", "192.168.100.1")

            result = await cert_manager.generate_server_certificate(
                common_name=config.pwa.RP_ID,
                san_domains=router_server_san_domains(),
                san_ips=[router_ip, setup_ap_ip, "127.0.0.1"],
                validity_days=100,
            )

            if not result.get("success"):
                errors = result.get("errors", ["Unknown error"])
                get_module_logger(__name__).error(
                    f"Failed to generate server.pem: {errors}"
                )
                return False

            if not await self._write_setup_server_material(
                server_cert_path, server_key_path, result
            ):
                return False
            get_module_logger(__name__).info(
                "Generated CA-signed server.pem (serial %s, expiry %s)",
                result.get("serial_number"),
                result.get("expiry_date"),
            )
            return True
        except Exception as exc:
            get_module_logger(__name__).error("Error generating server.pem: %s", exc)
            return False

    @staticmethod
    def _server_certificate_generation_reason(server_cert_path: Path) -> str | None:
        if not server_cert_path.exists():
            return "server.pem doesn't exist"
        with server_cert_path.open("rb") as stream:
            server_cert = x509.load_pem_x509_certificate(stream.read())
        if server_cert.issuer == server_cert.subject:
            return f"Detected self-signed server.pem (issuer: {server_cert.issuer.rfc4514_string()})"

        from ...certificates.manager import chain_matches_current_ca

        chain_ok, reason = chain_matches_current_ca(server_cert_path)
        return (
            None
            if chain_ok
            else f"server.pem does not chain to the current CA ({reason})"
        )

    @staticmethod
    async def _write_setup_server_material(
        server_cert_path: Path, server_key_path: Path, result: dict[str, Any]
    ) -> bool:
        get_module_logger(__name__).info("Writing server.pem...")
        try:
            await priv_write_async(
                str(server_cert_path),
                result["certificate"].encode(),
                mode="644",
                owner="root:gadnet",
                timeout=10.0,
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to write server.pem: {e}")
            return False

        get_module_logger(__name__).info("Writing server.key...")
        try:
            await priv_write_async(
                str(server_key_path),
                result["private_key"].encode(),
                mode="640",
                owner="root:gadnet",
                timeout=10.0,
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to write server.key: {e}")
            return False
        return True

    async def _persist_ca_to_lbu(self) -> bool:
        try:
            from ...infrastructure.system.lbu_debounce import (
                request_startup_lbu_commit,
            )

            if request_startup_lbu_commit("Setup AP CA infrastructure"):
                get_module_logger(__name__).info(
                    "CA infrastructure persistence scheduled (lbu commit)"
                )
                return True
            return False
        except Exception as e:
            get_module_logger(__name__).warning(f"Error persisting CA to LBU: {e}")
            get_module_logger(__name__).info(
                "   CA is still stored in /etc/gadnet/ca/ (filesystem-backed)"
            )
            return False

    async def _fallback_to_main_certificate(self) -> bool:
        try:
            from ...core.config import get_config

            config = get_config()

            main_cert = Path(config.security.SERVER_CERT_PATH)
            main_key = Path(config.security.SERVER_KEY_PATH)

            if main_cert.exists() and main_key.exists():
                try:
                    cert_data = main_cert.read_bytes()
                    cert = x509.load_pem_x509_certificate(cert_data)
                    if cert.issuer == cert.subject:
                        get_module_logger(__name__).error("=" * 60)
                        get_module_logger(__name__).error(
                            "❌ Cannot use self-signed main certificate as fallback!"
                        )
                        get_module_logger(__name__).error(
                            "   Main server certificate is self-signed, not CA-signed"
                        )
                        get_module_logger(__name__).error(
                            f"   Subject: {cert.subject.rfc4514_string()}"
                        )
                        get_module_logger(__name__).error(
                            f"   Issuer:  {cert.issuer.rfc4514_string()}"
                        )
                        get_module_logger(__name__).error(
                            "   Fix: Ensure CA infrastructure exists in /etc/gadnet/ca/"
                        )
                        get_module_logger(__name__).error("=" * 60)
                        return False
                    get_module_logger(__name__).info(
                        f"Main certificate is CA-signed by: {cert.issuer.rfc4514_string()}"
                    )

                    chain_count = cert_data.count(b"-----BEGIN CERTIFICATE-----")
                    if chain_count < 2:
                        get_module_logger(__name__).error("=" * 60)
                        get_module_logger(__name__).error(
                            "Main certificate is missing intermediate CA in chain!"
                        )
                        get_module_logger(__name__).error(
                            f"   Certificates in file: {chain_count} (need >= 2)"
                        )
                        get_module_logger(__name__).error(
                            "   Android requires: Server Cert + Intermediate CA"
                        )
                        get_module_logger(__name__).error("=" * 60)
                        return False

                except Exception as cert_check_err:
                    get_module_logger(__name__).warning(
                        f"Could not verify main certificate CA signature: {cert_check_err}"
                    )

                get_module_logger(__name__).warning(
                    "Using main server certificate as fallback for Setup AP"
                )

                get_module_logger(__name__).debug(
                    "Copying main certificate via gadnet-priv copy"
                )
                await priv_copy_async(
                    str(main_cert), str(self.setup_ap_cert_path), timeout=10.0
                )
                await priv_copy_async(
                    str(main_key), str(self.setup_ap_key_path), timeout=10.0
                )

                await priv_chmod_async("644", str(self.setup_ap_cert_path), timeout=5.0)
                await priv_chown_async(
                    "root:gadnet", str(self.setup_ap_cert_path), timeout=5.0
                )
                await priv_chmod_async("640", str(self.setup_ap_key_path), timeout=5.0)
                await priv_chown_async(
                    "root:gadnet", str(self.setup_ap_key_path), timeout=5.0
                )

                get_module_logger(__name__).info(
                    "✅ Fallback certificate applied successfully"
                )
                get_module_logger(__name__).info(
                    f"   Certificate: {self.setup_ap_cert_path}"
                )
                return True
            get_module_logger(__name__).error("❌ No fallback certificate available")
            get_module_logger(__name__).error(
                f"   Main cert path: {main_cert} (exists: {main_cert.exists()})"
            )
            get_module_logger(__name__).error(
                f"   Main key path: {main_key} (exists: {main_key.exists()})"
            )
            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"❌ Fallback certificate copy failed: {e}"
            )
            return False

    def _check_wifi_control_ready(self) -> bool:
        interface_name = None

        wifi_control_conf = Path("/etc/gadnet/wifi-control.conf")
        if wifi_control_conf.exists():
            try:
                with open(wifi_control_conf) as f:
                    for line in f:
                        if line.startswith("SETUP_AP_INTERFACE="):
                            interface_name = line.split("=", 1)[1].strip()
                            break
            except Exception as e:
                get_module_logger(__name__).debug(
                    f"Cannot read wifi-control config: {e}"
                )

        if not interface_name:
            try:
                import glob

                wl_ifaces = sorted(glob.glob("/sys/class/net/wl*"))
                if wl_ifaces:
                    interface_name = os.path.basename(wl_ifaces[0])
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

        if not interface_name:
            get_module_logger(__name__).debug(
                "No WiFi interface found in config or sysfs"
            )
            return False

        if not os.path.exists(f"/sys/class/net/{interface_name}"):
            get_module_logger(__name__).debug(
                f"Interface {interface_name} doesn't exist"
            )
            return False

        if self._interface_admin_up(interface_name):
            get_module_logger(__name__).debug(f"WiFi interface {interface_name} is UP")
            return True
        get_module_logger(__name__).debug(
            f"Interface {interface_name} exists but is DOWN"
        )
        return False

    @staticmethod
    def _interface_admin_up(
        interface_name: str, sysfs_net: Path = Path("/sys/class/net")
    ) -> bool:
        flags_path = sysfs_net / interface_name / "flags"
        try:
            flags = int(flags_path.read_text().strip(), 16)
        except (OSError, ValueError) as e:
            get_module_logger(__name__).debug(
                f"Cannot read interface flags for {interface_name}: {e}"
            )
            return False
        return bool(flags & 0x1)

    async def is_admin_configured(self) -> bool:
        try:
            configured = await db.get(self.admin_configured_key)
            if configured:
                get_module_logger(__name__).debug(
                    "Admin configuration flag found in database"
                )
                return True

            user_context = {
                "username": "system",
                "roles": ["admin"],
                "is_super_admin": True,
            }
            user_keys = await db.keys("users:*", user_context=user_context)
            for key in user_keys:
                user_data = await db.get(key)
                if user_data and isinstance(user_data, dict):
                    roles = user_data.get("roles", [])
                    if "admin" in roles:
                        await db.set(
                            self.admin_configured_key,
                            {
                                "configured": True,
                                "timestamp": datetime.now(UTC).isoformat(),
                                "username": user_data.get("username"),
                            },
                        )
                        get_module_logger(__name__).info(
                            f"Admin found: {user_data.get('username')}"
                        )
                        return True

            get_module_logger(__name__).debug("No admin configured yet")
            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error checking admin configuration: {e}"
            )
            return True

    async def reconcile_admin_flag(self) -> str:
        try:
            flag = await db.get(self.admin_configured_key)
            real_admin, username, ghosts = await self._scan_admin_authenticators(
                collect_ghosts=bool(flag)
            )
            if real_admin:
                if flag:
                    return ""
                await self._reassert_admin_flag(username)
                return "reasserted"
            if flag:
                await self._remove_ghost_admins(ghosts)
                await self._clear_stale_admin_flag()
                return "cleared"
            return ""
        except Exception as exc:
            get_module_logger(__name__).error(
                f"Admin flag reconciliation failed: {exc}"
            )
            return ""

    @staticmethod
    async def _scan_admin_authenticators(
        *, collect_ghosts: bool
    ) -> tuple[bool, str | None, list[tuple[str, str, str, bool]]]:
        user_context = {
            "username": "system",
            "roles": ["admin"],
            "is_super_admin": True,
        }
        user_keys = await db.keys("users:*", user_context=user_context)

        ghost_rows: list[tuple[str, str, str, bool]] = []
        real_admin_seen = False
        real_admin_username: str | None = None
        for key in user_keys:
            user_data = await db.get(key)
            if not (
                user_data
                and isinstance(user_data, dict)
                and "admin" in user_data.get("roles", [])
            ):
                continue
            user_uuid = user_data.get("uuid")
            username = user_data.get("username", "<unknown>")
            if await admin_authenticator_kind(db, user_data):
                real_admin_seen = True
                if real_admin_username is None:
                    real_admin_username = username
            elif collect_ghosts:
                ghost_rows.append(
                    (
                        user_uuid or "",
                        username,
                        str(user_data.get("auth_method", "<unset>")),
                        bool(user_data.get("certificate_serial")),
                    )
                )
        return real_admin_seen, real_admin_username, ghost_rows

    async def _reassert_admin_flag(self, real_admin_username: str | None) -> None:
        marked = await self._mark_admin_flag(real_admin_username or "system")
        get_module_logger(__name__).warning(
            "Re-asserted system:admin_configured - credentialed admin "
            f"'{real_admin_username}' exists but the flag was lost; "
            "restoring Stage 2 (runtime was on the pre-admin profile)"
        )
        try:
            from ...infrastructure.logging.audit_logger import (
                audit_logger,
            )

            await audit_logger.log_security_event(
                event_type="admin_flag_reasserted",
                username=real_admin_username or "system",
                severity="high",
                details={
                    "trigger": "startup_reconcile_admin_flag",
                    "reason": "flag_lost_admin_exists",
                    "redis_write_ok": marked,
                },
            )
        except Exception as _audit_err:
            get_module_logger(__name__).debug(
                f"admin_flag_reasserted audit emit failed: {_audit_err}"
            )

    @staticmethod
    async def _remove_ghost_admins(
        ghost_rows: list[tuple[str, str, str, bool]],
    ) -> None:
        for user_uuid, username, auth_method, has_serial in ghost_rows:
            if not user_uuid:
                continue
            try:
                await db.delete_user_with_indexes(user_uuid)
                get_module_logger(__name__).warning(
                    f"Removed ghost admin user '{username}' "
                    f"(uuid={user_uuid[:8]}...) - admin role without a "
                    "usable authenticator (no passkey, no certificate-2FA "
                    f"record; auth_method={auth_method} "
                    f"certificate_serial_present={has_serial}), "
                    "blocked operator re-onboarding"
                )
                try:
                    from ...infrastructure.logging.audit_logger import (
                        audit_logger,
                    )

                    await audit_logger.log_security_event(
                        event_type="webauthn_ghost_user_reconciled",
                        username=username,
                        severity="high",
                        details={
                            "user_uuid": user_uuid,
                            "trigger": "startup_reconcile_admin_flag",
                            "auth_method": auth_method,
                            "certificate_serial_present": has_serial,
                            "authenticator_kinds_checked": list(AUTHENTICATOR_KINDS),
                        },
                    )
                except Exception as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )
            except Exception as ghost_err:
                get_module_logger(__name__).error(
                    f"Failed to remove ghost admin user " f"'{username}': {ghost_err}"
                )

    async def _clear_stale_admin_flag(self) -> None:
        await db.delete(self.admin_configured_key)
        get_module_logger(__name__).warning(
            "Cleared stale system:admin_configured flag - no user with "
            "admin role and a usable authenticator (passkey or "
            "certificate-2FA record) found in users:*"
        )

        try:
            from ...startup.first_boot import clear_first_boot_marker

            cleared_marker = await clear_first_boot_marker()
            if cleared_marker:
                get_module_logger(__name__).warning(
                    "Cleared stale first-boot marker file"
                )
        except Exception as marker_err:
            get_module_logger(__name__).error(
                f"first-boot marker clear failed: {marker_err}"
            )

    def is_client_on_setup_ap(self, client_ip: str | None) -> bool:
        if not client_ip or client_ip in ("unknown", "127.0.0.1", "::1"):
            return False
        if self.setup_ap_mode == "bridged":
            return False
        try:
            setup_network = ipaddress.ip_network(self.setup_network, strict=False)
            return ipaddress.ip_address(client_ip) in setup_network
        except (ValueError, TypeError):
            get_module_logger(__name__).warning(
                f"Could not parse client_ip={client_ip} for subnet check"
            )
            return False

    def begin_deferred_lbu_commits(self) -> None:
        self._lbu_defer_depth += 1

    async def flush_deferred_lbu_commits(self, reason: str) -> bool | None:
        if self._lbu_defer_depth > 0:
            self._lbu_defer_depth -= 1
        if self._lbu_defer_depth > 0 or self._lbu_commit_pending is None:
            return None
        pending = self._lbu_commit_pending
        self._lbu_commit_pending = None
        try:
            return await self._commit_lbu_now(f"{reason} ({pending})")
        except asyncio.CancelledError:
            self._lbu_commit_pending = (
                pending
                if self._lbu_commit_pending is None
                else f"{pending}, {self._lbu_commit_pending}"
            )
            raise

    async def _commit_lbu_now(self, reason: str) -> bool | None:
        try:
            from ...infrastructure.system.lbu_debounce import lbu_commit_guard
            from ...infrastructure.system.privileged import priv_lbu_commit_async

            async with lbu_commit_guard():
                committed = await priv_lbu_commit_async()
        except Exception as commit_err:
            get_module_logger(__name__).warning(
                f"lbu commit failed (reason={reason}): {commit_err}"
            )
            return None
        if committed:
            get_module_logger(__name__).info(f"lbu commit succeeded (reason={reason})")
        else:
            get_module_logger(__name__).warning(
                f"lbu commit skipped (low disk; state reverts on reboot until the "
                f"next commit, reason={reason})"
            )
        return committed

    async def _commit_lbu_or_defer(self, reason: str) -> bool | None:
        if self._lbu_defer_depth > 0:
            self._lbu_commit_pending = (
                reason
                if self._lbu_commit_pending is None
                else f"{self._lbu_commit_pending}, {reason}"
            )
            get_module_logger(__name__).debug(
                f"lbu commit deferred to end of finalize window (reason={reason})"
            )
            return None
        return await self._commit_lbu_now(reason)

    async def mark_admin_configured(
        self, username: str, *, defer_zones: bool = False
    ) -> None:
        if not await self._mark_admin_flag(username):
            get_module_logger(__name__).critical(
                "admin_flag Redis write failed - continuing with on-disk marker as "
                "fallback (PHASE 7 reads file first; lifespan re-asserts on next start)"
            )
        if defer_zones:
            spawn_bg(
                self._create_zones_background(username),
                name="setup_create_zones_background",
                registry=_BACKGROUND_TASKS,
                module_name=__name__,
            )
            return
        await self._create_zones_background(username)

    async def _ensure_setup_complete_marker(self, reason: str) -> bool:
        if self._skip_system_ops:
            return True

        marker_path = self.config_dir / ".setup-complete"
        try:
            if marker_path.exists():
                return True
        except OSError as exists_err:
            get_module_logger(__name__).warning(
                f"Cannot stat {marker_path}: {exists_err}"
            )
            return False

        body = f"completed={datetime.now(UTC).isoformat()}\nreason={reason}\n"

        try:
            self.config_dir.mkdir(parents=True, exist_ok=True)
            fd, tmp_path_str = tempfile.mkstemp(
                prefix=marker_path.name + ".",
                suffix=".tmp",
                dir=str(self.config_dir),
            )
            tmp_path = Path(tmp_path_str)
            try:
                with os.fdopen(fd, "w") as f:
                    f.write(body)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, marker_path)
            except Exception:
                with contextlib.suppress(OSError):
                    tmp_path.unlink()
                raise
            get_module_logger(__name__).info(
                f"Created {marker_path} marker (reason={reason})"
            )
        except Exception as write_err:
            get_module_logger(__name__).warning(
                f"Failed to create setup-complete marker at {marker_path}: "
                f"{write_err}"
            )
            return False

        await self._commit_lbu_or_defer(f"setup-complete marker ({reason})")

        return True

    async def _mark_admin_flag(self, username: str) -> bool:
        redis_ok = False
        try:
            await db.set(
                self.admin_configured_key,
                {
                    "configured": True,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "username": username,
                },
            )
            get_module_logger(__name__).info(f"Marked admin as configured: {username}")
            redis_ok = True
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to mark admin as configured: {e}"
            )
            try:
                from api.infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="admin_flag_redis_write_failed",
                    username=username,
                    severity="critical",
                    details={
                        "key": self.admin_configured_key,
                        "error": str(e),
                        "fallback": "on-disk marker + lifespan re-assertion",
                    },
                )
            except Exception as _audit_exc:
                get_module_logger(__name__).warning(
                    f"admin_flag_redis_write_failed audit emit also failed: {_audit_exc}"
                )

        await self._ensure_setup_complete_marker("admin_flag_marked")

        try:
            cleared = await db.delete_pattern("setup_pin_attempt:*")
            if cleared:
                get_module_logger(__name__).info(
                    f"Cleared {cleared} stale setup_pin_attempt:* counters "
                    "after admin transition"
                )
        except Exception as cleanup_err:
            get_module_logger(__name__).debug(
                f"setup_pin_attempt:* cleanup best-effort failed: {cleanup_err}"
            )

        return redis_ok

    async def reserve_zone_transition(self) -> str | None:
        ttl = _get_system_value("ZONE_CREATION_LOCK_TTL_SECONDS", 300, int)
        owner = secrets.token_urlsafe(24)
        if await db.set_nx(_ZONE_TRANSITION_KEY, owner, expire=ttl) is True:
            return owner
        if (await db.mget_primary([_ZONE_TRANSITION_KEY]))[0] is None:
            raise NetworkError("Zone transition reservation was not acknowledged")
        return None

    async def release_zone_transition(self, owner: str) -> None:
        try:
            if (
                await db.delete_matching_primary(_ZONE_TRANSITION_KEY, owner)
                is not True
            ):
                _audit_silent_logger.debug(
                    "Zone transition reservation release unconfirmed"
                )
        except Exception as exc:
            _audit_silent_logger.debug(
                "Zone transition reservation release failed", exc_info=exc
            )

    async def _create_zones_background(
        self, username: str, *, reservation: str | None = None
    ) -> None:
        owner = reservation or await self.reserve_zone_transition()
        if owner is None:
            await self._audit_zone_transition(
                "zone_creation_duplicate_skipped",
                username,
                "low",
                {"current_pid": os.getpid(), "lock_key": _ZONE_TRANSITION_KEY},
            )
            return
        try:
            async with security_lock(_ZONE_TRANSITION_KEY, timeout=0):
                if (await db.mget_primary([_ZONE_TRANSITION_KEY]))[0] != owner:
                    return
                await self._run_zone_transition(username, retry=reservation is not None)
        except TimeoutError:
            get_module_logger(__name__).info("Zone transition already executing")
        finally:
            await self.release_zone_transition(owner)

    async def _run_zone_transition(self, username: str, *, retry: bool) -> None:
        started = time.monotonic()
        await self._audit_zone_transition(
            "zone_creation_started", username, "low", {"phase": "C"}
        )
        try:
            from api.network.zones import zone_manager
            from api.network.zones.models import NetworkTopology

            if retry and not await self._prepare_failed_zone_retry():
                return
            if not zone_manager._initialized or not zone_manager._topology:
                raise NetworkError("Zone topology is unavailable")
            await self._sweep_setup_transition_firewall()
            if zone_manager._topology == NetworkTopology.FLAT_NETWORK:
                await self._configure_post_admin_flat_zones(zone_manager, username)
                await self._publish_setup_zones_ready()
        except Exception as exc:
            await self._record_zone_transition_failure(
                username, exc, time.monotonic() - started
            )
            return

        duration = time.monotonic() - started
        await self._audit_zone_transition(
            "zone_creation_completed",
            username,
            "low",
            {
                "topology": str(zone_manager._topology),
                "zones": list(zone_manager.zones),
                "duration_s": round(duration, 2),
            },
        )
        self._record_zone_transition_metrics(duration, "success")

    async def _prepare_failed_zone_retry(self) -> bool:
        if not await db.get("setup:zones_failed"):
            return False
        for key in ("setup:zones_ready", "setup:zones_failed"):
            if await db.delete_confirmed(key) is not True:
                raise NetworkError(
                    f"Could not clear previous zone transition status: {key}"
                )
        return True

    @staticmethod
    async def _audit_zone_transition(
        event: str, username: str, severity: str, details: dict[str, Any]
    ) -> None:
        from api.infrastructure.logging.audit_logger import audit_logger

        try:
            await audit_logger.log_security_event(
                event_type=event, username=username, severity=severity, details=details
            )
        except Exception as exc:
            _audit_silent_logger.debug(
                "Zone transition audit failed: %s", event, exc_info=exc
            )

    @staticmethod
    def _record_zone_transition_metrics(duration: float, outcome: str) -> None:
        from api.monitoring.metrics import transition_seconds, transitions_total

        try:
            transition_seconds.labels(phase="C").observe(duration)
            transitions_total.labels(outcome=outcome).inc()
        except Exception as exc:
            _audit_silent_logger.debug("Zone transition metric failed", exc_info=exc)

    async def _record_zone_transition_failure(
        self, username: str, error: Exception, duration: float
    ) -> None:
        details = {
            "error": str(error)[:500],
            "duration_s": round(duration, 2),
            "correlation_id": correlation_id_var.get(),
        }
        await self._audit_zone_transition(
            "zone_creation_failed", username, "critical", details
        )
        self._record_zone_transition_metrics(duration, "zone_creation_failed")
        try:
            if (
                await db.set(
                    "setup:zones_failed",
                    {
                        **details,
                        "timestamp": datetime.now(UTC).isoformat(),
                        "username": username,
                    },
                    expire=86400,
                )
                is not True
            ):
                get_module_logger(__name__).error(
                    "Zone transition failure marker was not acknowledged"
                )
        except Exception as exc:
            _audit_silent_logger.debug(
                "Zone transition failure marker write failed", exc_info=exc
            )
        get_module_logger(__name__).warning(
            "Deferred zone configuration failed: %s", error, exc_info=error
        )

    async def _publish_setup_zones_ready(self) -> None:
        if (
            await db.set(
                "setup:zones_ready",
                {"ready": True, "timestamp": datetime.now(UTC).isoformat()},
                expire=86400,
            )
            is not True
        ):
            raise NetworkError("Zone readiness write was not acknowledged")

    async def _sweep_setup_transition_firewall(self) -> None:
        from api.network.captive_portal.setup_https_grant import flush_grant_set

        try:
            removed = await self._nft_finalize_sweep()
            await flush_grant_set()
            get_module_logger(__name__).info(
                "Removed %d Stage 1 firewall rules", removed
            )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Stage 1 firewall cleanup failed: %s", exc
            )

    async def _configure_post_admin_flat_zones(
        self, zone_manager: "ZoneManager", username: str
    ) -> None:
        if (
            await zone_manager._dhcp_svc.update_base_dnsmasq_for_flat_mode(
                admin_configured=True, apply=False
            )
            is not True
        ):
            raise NetworkError("Post-admin base DHCP profile was not prepared")

        isolation_zone = zone_manager.zones.get("isolation")
        if isolation_zone is not None:
            await zone_manager._dhcp_svc.configure_dhcp(
                isolation_zone, flat_mode=True, admin_configured=True, skip_restart=True
            )
        await self._release_stale_setup_leases(zone_manager)
        await self._cleanup_setup_static_config()
        if (
            await zone_manager._create_default_zones(require_dnsmasq_restart=True)
            is not True
        ):
            raise NetworkError("Default zone configuration was not applied")
        await self._assign_setup_admin_devices(zone_manager, username)

    async def _release_stale_setup_leases(self, zone_manager: "ZoneManager") -> None:
        try:
            iso_start = ipaddress.IPv4Address(
                _get_system_value("FLAT_ISOLATION_IP_START", "192.168.1.151")
            )
            iso_end = ipaddress.IPv4Address(
                _get_system_value("FLAT_ISOLATION_IP_END", "192.168.1.250")
            )
            router_ip = _get_system_value("ROUTER_IP", "192.168.1.1")
            lease_keys = await db.keys("dhcp_lease:*", user_context=None)
            released = 0
            for key in lease_keys:
                lease = await db.get(key)
                if not lease:
                    continue
                ip_str = lease.get("ip_address")
                if not ip_str or ip_str == router_ip:
                    continue
                try:
                    ip_int = int(ipaddress.IPv4Address(ip_str))
                except (ValueError, ipaddress.AddressValueError):
                    continue
                if int(iso_start) <= ip_int <= int(iso_end):
                    mac = key.split(":", 1)[1] if ":" in key else None
                    if mac:
                        if (
                            await zone_manager._dhcp_svc.release_and_remove_lease(
                                mac, lease_ip_hint=ip_str
                            )
                            is True
                        ):
                            released += 1
            if released:
                get_module_logger(__name__).info(
                    f"Released {released} stale isolation-range "
                    f"lease(s) after admin registration"
                )
        except Exception as sweep_err:
            get_module_logger(__name__).warning(
                f"Stale isolation-lease sweep failed: {sweep_err}"
            )

    @staticmethod
    async def _cleanup_setup_static_config() -> None:
        try:
            from api.certificates.network.ip_binding import cert_ip_binding_manager

            await cert_ip_binding_manager.cleanup_stale_admin_static_conf()
        except Exception as exc:
            get_module_logger(__name__).warning(
                "admin-static.conf cleanup failed: %s", exc
            )

    async def _assign_setup_admin_devices(
        self, zone_manager: "ZoneManager", username: str
    ) -> None:
        try:
            cursor = 0
            while True:
                cursor, keys = await db.scan(
                    cursor=cursor, match="mac_cert_binding:*", count=100
                )
                for key in keys:
                    await self._assign_setup_admin_device(zone_manager, username, key)
                if cursor == 0:
                    break
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Admin-device auto-assign step failed: %s", exc
            )

    async def _assign_setup_admin_device(
        self, zone_manager: "ZoneManager", username: str, key: str
    ) -> None:
        binding = await db.get(key)
        if (
            not isinstance(binding, dict)
            or binding.get("source") != "admin_enrollment_finalize"
            or binding.get("username") != username
            or binding.get("zone") != "admin"
        ):
            return
        mac = mac_from_cert_binding_key(key)
        if not mac:
            return
        device = await db.get(f"device_info:{mac}")
        if isinstance(device, dict) and device.get("zone") == "admin":
            return
        hostname = device.get("hostname") if isinstance(device, dict) else None
        name = (
            hostname.strip()
            if isinstance(hostname, str) and hostname != "unknown"
            else ""
        )
        mac_prefix = mac[:8] + "..."
        try:
            await zone_manager.assign_device_to_zone(
                device_mac=mac,
                device_name=name or mac,
                zone_id="admin",
                assigned_by=f"admin_enrollment_finalize:{username}",
            )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Failed to assign admin device %s: %s", mac_prefix, exc
            )
            return
        await self._audit_zone_transition(
            "admin_device_zone_assigned",
            username,
            "medium",
            {
                "mac_prefix": mac_prefix,
                "zone": "admin",
                "source": "admin_enrollment_finalize",
            },
        )

    async def enable_post_registration_internet(self) -> bool:
        if self._skip_system_ops:
            get_module_logger(__name__).info(
                "Skipping post-registration internet enable (dev mode)"
            )
            return True

        try:
            if self._lan_setup_interface:
                get_module_logger(__name__).info(
                    f"Removing setup IP from {self._lan_setup_interface} for WAN use"
                )
                ret, _, stderr = await run_command_with_timeout(
                    priv_command_argv(
                        "ip",
                        "addr",
                        "del",
                        f"{self.setup_ip}/24",
                        "dev",
                        self._lan_setup_interface,
                    ),
                    timeout=10.0,
                )
                if ret != 0:
                    get_module_logger(__name__).warning(
                        f"Could not remove setup IP from {self._lan_setup_interface}: {stderr.decode(errors='replace')}"
                    )
                self._lan_setup_interface = None

            wan_interface = await self._detect_wan_interface()
            if not wan_interface:
                get_module_logger(__name__).error(
                    "Cannot enable internet: WAN interface not detected"
                )
                return False

            setup_iface = self.setup_interface or "wlan0"

            if not await self._nft_apply_part(
                setup_ap_nft.PART_POSTREG,
                lambda: setup_ap_nft.postreg_rules(
                    self.setup_network,
                    setup_iface,
                    wan_interface,
                    with_forward=self._setup_iface_rules_apply(),
                ),
            ):
                return False

            get_module_logger(__name__).info(
                "Post-registration internet enabled on Setup AP"
            )
            try:
                from api.infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="setup_ap_kept_with_nat",
                    username="system",
                    severity="medium",
                    details={
                        "setup_network": self.setup_network,
                        "wan_interface": wan_interface,
                        "setup_interface": setup_iface,
                    },
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "setup_ap_kept_with_nat audit emit failed",
                    exc_info=_audit_exc,
                )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to enable post-registration internet: {e}", exc_info=True
            )
            return False

    async def _detect_lan_ip(self) -> str | None:
        if self._skip_system_ops:
            return None

        for iface in ("br-lan", "eth1"):
            try:
                ret, stdout, _ = await run_command_with_timeout(
                    ["ip", "-4", "addr", "show", iface], timeout=5.0
                )
                if ret == 0 and stdout:
                    text = (
                        stdout.decode("utf-8", errors="replace")
                        if isinstance(stdout, bytes)
                        else stdout
                    )
                    for line in text.split("\n"):
                        if "inet " in line:
                            return line.strip().split()[1].split("/")[0]
            except Exception:
                continue
        return None

    _CAPTIVE_DETECTION_DOMAINS = [
        "www.msftconnecttest.com",
        "www.msftncsi.com",
        "captive.apple.com",
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "clients3.google.com",
        "detectportal.firefox.com",
    ]

    _SETUP_TRUST_NXDOMAIN_DOMAINS = [
        "ctldl.windowsupdate.com",
        "crl.microsoft.com",
        "ocsp.digicert.com",
        "ocsp.msocsp.com",
        "oneocsp.microsoft.com",
        "crl3.digicert.com",
        "crl4.digicert.com",
        "dns.msftncsi.com",
    ]

    _SETUP_DNS_OVERRIDE_DOMAINS = (
        _CAPTIVE_DETECTION_DOMAINS + _SETUP_TRUST_NXDOMAIN_DOMAINS
    )

    _DNSMASQ_PIDFILE_CANDIDATES = (
        "/var/run/dnsmasq/dnsmasq.pid",
        _get_system_value("DNSMASQ_PID", "/var/run/dnsmasq.pid"),
    )

    @staticmethod
    async def _read_pidfile(path: str) -> int | None:
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read().strip()
            return int(text) if text.isdigit() else None
        except (OSError, ValueError):
            pass
        try:
            ret, out, _ = await run_command_with_timeout(
                ["doas", "/bin/cat", path], timeout=5.0, quiet_timeout=True
            )
            if ret == 0 and out:
                text = out.decode(errors="replace").strip()
                return int(text) if text.isdigit() else None
        except Exception as e:
            get_module_logger(__name__).debug(f"pidfile {path} unreadable: {e}")
        return None

    def _captive_dns_pending_path(self) -> Path:
        return self._dnsmasq_state_dir / ".dnsmasq-captive-restart-pending"

    def _strip_captive_dns_entries(self, content: str) -> str:
        lines = content.splitlines(keepends=True)
        remove_patterns = {"dhcp-option=114,", "dhcp-option-force=114,"}
        for domain in self._SETUP_DNS_OVERRIDE_DOMAINS:
            remove_patterns.add(f"address=/{domain}/")

        comment_markers = [
            "# RFC 8910: Captive Portal Identification",
            "# Tells iOS 14+, Android 11+, macOS",
            "# Uses HTTP so devices without CA cert",
            "# The HTTPS endpoint (port 8443)",
            "# Removed after initial setup",
            "# Captive portal detection domains - SETUP MODE",
            "# Intercept OS connectivity-check domains",
            "# and the OS thinks internet is available",
            "# Cleaned up by stop_setup_ap()",
            "# Windows/Edge cert chain validation helpers",
            "# falls back to its local cert store",
            "# Matches the pattern used in config/gadnet",
            "# Setup AP. Without these, Edge often hangs",
            "# before it ever gets to render the portal page",
        ]

        filtered = []
        for line in lines:
            stripped = line.strip()
            if any(stripped.startswith(p) for p in remove_patterns):
                continue
            if any(stripped.startswith(m) for m in comment_markers):
                continue
            filtered.append(line)

        return "".join(filtered)

    async def reconcile_captive_dns_state(self) -> bool:
        if self._skip_system_ops:
            return True
        try:
            from ...core.admin_state import is_admin_configured

            if not await is_admin_configured():
                return True
            if await self._pre_admin_dnsmasq_handoff_needed():
                if not await self._stop_unified_pre_admin_dnsmasq():
                    return False
            return await self._cleanup_system_dnsmasq_captive_entries()
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Captive DNS boot reconcile failed: %s", exc
            )
            return False

    async def _cleanup_system_dnsmasq_captive_entries(self) -> bool:
        if self._skip_system_ops:
            return True
        dnsmasq_conf = Path("/etc/dnsmasq.conf")
        pending = self._captive_dns_pending_path()
        legacy_pending = self.config_dir / pending.name
        try:
            async with dnsmasq_service_lock():
                legacy_restart_pending = await asyncio.to_thread(legacy_pending.exists)
                restart_pending = legacy_restart_pending or await asyncio.to_thread(
                    pending.exists
                )
                try:
                    content = await asyncio.to_thread(
                        dnsmasq_conf.read_text, encoding="utf-8"
                    )
                except FileNotFoundError:
                    return not restart_pending
                new_content = self._strip_captive_dns_entries(content)
                if new_content == content and not restart_pending:
                    return True
                if new_content != content:
                    await asyncio.to_thread(pending.touch)
                    await priv_write_async(
                        str(dnsmasq_conf), new_content.encode(), mode="644", timeout=5.0
                    )
                if not await self._restart_dnsmasq_after_captive_cleanup():
                    return False
                if legacy_restart_pending and legacy_pending != pending:
                    try:
                        await asyncio.to_thread(legacy_pending.unlink, missing_ok=True)
                    except PermissionError:
                        await priv_remove_async(str(legacy_pending), force=True)
                await asyncio.to_thread(pending.unlink, missing_ok=True)
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Failed to clean up system dnsmasq captive entries: %s", exc
            )
            return False

        get_module_logger(__name__).info(
            "Removed captive portal detection entries from system dnsmasq"
        )
        try:
            from api.infrastructure.logging.audit_logger import (
                audit_logger,
            )

            await audit_logger.log_security_event(
                event_type="captive_dns_entries_cleaned",
                username="system",
                severity="medium",
                details={"reload_method": "rc-service restart"},
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "captive_dns_entries_cleaned audit emit failed",
                exc_info=_audit_exc,
            )
        return True

    async def _restart_dnsmasq_after_captive_cleanup(self) -> bool:
        pid_before = await self._main_dnsmasq_pid()
        code, _, _ = await run_command_with_timeout(
            ["doas", "/sbin/rc-service", "dnsmasq", "restart"], timeout=15.0
        )
        pid_after = await self._main_dnsmasq_pid()
        if pid_after is not None and pid_after != pid_before:
            if code == 0 and await self._main_dnsmasq_service_started():
                note_dnsmasq_restarted()
                return True
        elif pid_before is not None and await self._is_main_dnsmasq_process(pid_before):
            if await self._stop_main_dnsmasq_for_reload(pid_before):
                return await self._ensure_main_dnsmasq_running_locked()
        elif code != 0:
            return await self._ensure_main_dnsmasq_running_locked()

        get_module_logger(__name__).warning(
            "dnsmasq restart not confirmed after captive cleanup (before=%s, after=%s, exit=%s)",
            pid_before,
            pid_after,
            code,
        )
        return False

    async def _stop_main_dnsmasq_for_reload(self, pid: int) -> bool:
        await run_command_with_timeout(
            ["doas", "/sbin/rc-service", "dnsmasq", "stop"], timeout=10.0
        )
        if await self._wait_for_main_dnsmasq_exit(pid):
            return True
        if await self._is_main_dnsmasq_process(pid):
            await priv_kill_async(pid, timeout=5.0)
        return await self._wait_for_main_dnsmasq_exit(pid)

    async def _wait_for_main_dnsmasq_exit(self, pid: int) -> bool:
        for _ in range(6):
            if not await self._is_main_dnsmasq_process(pid):
                return True
            await asyncio.sleep(0.5)
        return not await self._is_main_dnsmasq_process(pid)

    @staticmethod
    async def _read_process_args(pid: int) -> list[bytes]:
        try:
            raw = await asyncio.to_thread(Path(f"/proc/{pid}/cmdline").read_bytes)
        except FileNotFoundError:
            return []
        return raw.split(b"\0") if raw else []

    async def _uses_pre_admin_dnsmasq_config(self, pid: int, config: Path) -> bool:
        return self._process_uses_dnsmasq_config(
            await self._read_process_args(pid), config
        )

    @staticmethod
    def _process_uses_dnsmasq_config(args: list[bytes], config: Path) -> bool:
        config_arg = os.fsencode(config)
        return any(
            arg in (b"--conf-file=" + config_arg, b"-C" + config_arg)
            or (arg in (b"-C", b"--conf-file") and next_arg == config_arg)
            for arg, next_arg in pairwise(args)
        )

    async def _pre_admin_dnsmasq_pids(self, config: Path) -> list[int]:
        code, stdout, _ = await run_command_with_timeout(
            ["pgrep", "-x", "dnsmasq"], timeout=5.0
        )
        if code == 1:
            return []
        if code != 0:
            raise NetworkError("Pre-admin dnsmasq process lookup failed")
        return [
            pid
            for pid in map(int, stdout.split())
            if pid > 1 and await self._uses_pre_admin_dnsmasq_config(pid, config)
        ]

    def _dnsmasq_handoff_pending_path(self) -> Path:
        return self._dnsmasq_state_dir / ".dnsmasq-handoff-pending"

    async def _pre_admin_dnsmasq_handoff_needed(self) -> bool:
        if await asyncio.to_thread(self._dnsmasq_handoff_pending_path().exists):
            return True
        config = Path(_PRE_ADMIN_DNSMASQ_CONFIG)
        pidfile = Path(_PRE_ADMIN_DNSMASQ_PIDFILE)
        if await asyncio.to_thread(lambda: pidfile.exists() or config.exists()):
            return bool(await self._pre_admin_dnsmasq_pids(config))
        return False

    async def _stop_unified_pre_admin_dnsmasq(self) -> bool:
        if self._skip_system_ops:
            return True
        try:
            async with self._dnsmasq_handoff_lock:
                pending = self._dnsmasq_handoff_pending_path()
                await asyncio.to_thread(pending.touch)
                if not await self._transfer_pre_admin_dnsmasq():
                    return False
                await asyncio.to_thread(pending.unlink, missing_ok=True)
        except Exception as exc:
            get_module_logger(__name__).warning("Pre-admin DNS handoff failed: %s", exc)
            return False
        return True

    async def _transfer_pre_admin_dnsmasq(self) -> bool:
        log = get_module_logger(__name__)
        pidfile = Path(_PRE_ADMIN_DNSMASQ_PIDFILE)
        config = Path(_PRE_ADMIN_DNSMASQ_CONFIG)
        try:
            pids = await self._pre_admin_dnsmasq_pids(config)
            for pid in pids:
                if await self._uses_pre_admin_dnsmasq_config(pid, config):
                    await priv_kill_async(pid, timeout=5.0)
            if pids:
                async with asyncio.timeout(3.0):
                    while any(
                        [
                            await self._uses_pre_admin_dnsmasq_config(p, config)
                            for p in pids
                        ]
                    ):
                        await asyncio.sleep(0.1)
        except Exception as exc:
            log.warning("Pre-admin dnsmasq exit unconfirmed: %s", exc)
            return False

        for path in (pidfile, config):
            with contextlib.suppress(OSError):
                await asyncio.to_thread(path.unlink, missing_ok=True)

        if pids:
            try:
                await self._remove_pre_admin_dnsmasq_runlevel()
            except Exception as exc:
                log.warning("Pre-admin dnsmasq runlevel cleanup failed: %s", exc)
        return await self._ensure_main_dnsmasq_running()

    async def _remove_pre_admin_dnsmasq_runlevel(self) -> None:
        code, _, stderr = await run_command_with_timeout(
            ["doas", "/sbin/rc-update", "del", "dnsmasq-gadnet-setup", "default"],
            timeout=5.0,
        )
        if code != 0:
            get_module_logger(__name__).debug(
                "Could not remove pre-admin dnsmasq from runlevel: %s",
                stderr.decode(errors="replace"),
            )
            return
        await self._commit_lbu_or_defer("TBA-H-01 pre-admin teardown")

    async def _ensure_main_dnsmasq_running(self) -> bool:
        async with dnsmasq_service_lock():
            return await self._ensure_main_dnsmasq_running_locked()

    @staticmethod
    async def _main_dnsmasq_service_started() -> bool:
        code, _, _ = await run_command_with_timeout(
            ["doas", "/sbin/rc-service", "dnsmasq", "status"], timeout=5.0
        )
        return code == 0

    async def _is_main_dnsmasq_process(self, pid: int) -> bool:
        args = await self._read_process_args(pid)
        return (
            bool(args)
            and os.path.basename(args[0]) == b"dnsmasq"
            and not self._process_uses_dnsmasq_config(
                args, Path(_PRE_ADMIN_DNSMASQ_CONFIG)
            )
        )

    async def _main_dnsmasq_pid(self) -> int | None:
        for path in self._DNSMASQ_PIDFILE_CANDIDATES:
            pid = await self._read_pidfile(path)
            if pid is not None and pid > 1 and await self._is_main_dnsmasq_process(pid):
                return pid
        return None

    async def _ensure_main_dnsmasq_running_locked(self) -> bool:
        log = get_module_logger(__name__)
        try:
            if await self._main_dnsmasq_service_started():
                if await self._main_dnsmasq_pid() is not None:
                    return True
                log.warning("OpenRC reports dnsmasq started without a verified daemon")
                return False

            if await self._main_dnsmasq_pid() is not None:
                await self._audit_unsupervised_dnsmasq()
                return False

            code, _, stderr = await run_command_with_timeout(
                priv_command_argv("dnsmasq_check"), timeout=10.0
            )
            if code != 0:
                log.error(
                    "dnsmasq config invalid: %s",
                    stderr.decode(errors="replace").strip(),
                )
                return False

            await run_command_with_timeout(
                ["doas", "/sbin/rc-service", "dnsmasq", "zap"], timeout=5.0
            )
            code, _, stderr = await run_command_with_timeout(
                ["doas", "/sbin/rc-service", "dnsmasq", "start"], timeout=10.0
            )
            already_running = b"already running" in stderr.lower()
            if code != 0 and not already_running:
                log.warning("Main dnsmasq start failed (exit %s)", code)
                return False

            if await self._main_dnsmasq_pid() is None:
                log.warning("No verified main dnsmasq process after start")
                return False
            if not await self._main_dnsmasq_service_started():
                await self._audit_unsupervised_dnsmasq()
                return False
        except Exception as exc:
            log.warning("Main dnsmasq readiness could not be confirmed: %s", exc)
            return False

        note_dnsmasq_restarted()
        return True

    @staticmethod
    async def _audit_unsupervised_dnsmasq() -> None:
        get_module_logger(__name__).warning(
            "The main dnsmasq process is running without confirmed OpenRC supervision"
        )
        try:
            from api.infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="dnsmasq_unsupervised",
                username="system",
                severity="high",
                details={
                    "reason": "openrc_state_desync",
                    "impact": (
                        "dnsmasq will not be respawned if it dies; "
                        "LAN loses DHCP and DNS"
                    ),
                    "remediation": (
                        "rc-service dnsmasq restart during a maintenance "
                        "window (brief LAN DNS interruption)"
                    ),
                },
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "dnsmasq_unsupervised audit emit failed",
                exc_info=_audit_exc,
            )

    async def _detect_lan_setup_interface(self) -> str | None:
        if self._skip_system_ops:
            return None

        from ...core.config import resolve_lan_interfaces

        candidates = resolve_lan_interfaces()
        if not candidates:
            candidates = ["eth0", "eth1", "end0", "end1"]
        best_candidate = None

        for iface in candidates:
            if not os.path.exists(f"/sys/class/net/{iface}"):
                continue

            try:
                ret, stdout, _ = await run_command_with_timeout(
                    ["cat", f"/sys/class/net/{iface}/carrier"], timeout=3.0
                )
                carrier_text = (
                    stdout.decode("utf-8", errors="replace")
                    if isinstance(stdout, bytes)
                    else (stdout or "")
                )
                if ret != 0 or carrier_text.strip() != "1":
                    continue
            except Exception:
                continue

            if best_candidate is None:
                best_candidate = iface

            ret, stdout, _ = await run_command_with_timeout(
                ["ip", "-4", "addr", "show", iface], timeout=5.0
            )

            ip_text = (
                stdout.decode("utf-8", errors="replace")
                if isinstance(stdout, bytes)
                else (stdout or "")
            )
            if ret == 0 and "inet " in ip_text:
                get_module_logger(__name__).info(
                    f"Interface {iface} has existing IP - potentially WAN"
                )
                continue

            get_module_logger(__name__).info(
                f"Detected LAN interface {iface} for setup access (cable connected, no IP)"
            )
            return iface

        if best_candidate:
            get_module_logger(__name__).info(
                f"Using {best_candidate} for setup access as fallback (cable connected, has IP)"
            )
            return best_candidate

        return None

    async def _detect_wan_interface(self) -> str | None:
        if self._skip_system_ops:
            return "eth0"

        from ...core.config import (
            resolve_lan_interfaces,
            resolve_wan_interface_optional,
        )

        resolved = resolve_wan_interface_optional()
        if resolved and os.path.exists(f"/sys/class/net/{resolved}"):
            return resolved

        lan_members = resolve_lan_interfaces()
        candidates = [
            name for name in ["eth0", "end0", "eth1", "end1"] if name not in lan_members
        ]

        try:
            for iface in candidates:
                if not os.path.exists(f"/sys/class/net/{iface}"):
                    continue
                ret, stdout, _ = await run_command_with_timeout(
                    ["ip", "-4", "addr", "show", iface], timeout=5.0
                )
                if ret == 0 and stdout and b"inet " in stdout:
                    get_module_logger(__name__).debug(
                        f"WAN interface detected (has IP): {iface}"
                    )
                    return iface

            for iface in candidates:
                if os.path.exists(f"/sys/class/net/{iface}"):
                    get_module_logger(__name__).debug(
                        f"WAN interface fallback (exists): {iface}"
                    )
                    return iface

            get_module_logger(__name__).error(
                f"No WAN interface found (tried {', '.join(candidates)})"
            )
            return None

        except Exception as e:
            get_module_logger(__name__).error(f"WAN interface detection failed: {e}")
            return None

    async def is_main_wifi_configured(self) -> bool:
        try:
            metadata = await db.get("network:wifi_config_metadata")
            if metadata and isinstance(metadata, dict) and metadata.get("modified_by"):
                get_module_logger(__name__).debug(
                    f"Main WiFi configured by: {metadata.get('modified_by')}"
                )
                return True

            get_module_logger(__name__).debug("Main WiFi not yet configured by admin")
            return False

        except Exception as e:
            get_module_logger(__name__).error(f"Error checking WiFi configuration: {e}")
            return False

    def _generate_ap_credentials(self) -> tuple[str, str]:
        unique_id = secrets.token_hex(3).upper()
        ssid = f"GadNet-Setup-{unique_id}"

        chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        password = "".join(secrets.choice(chars) for _ in range(20))

        return ssid, password

    def _generate_qr_ascii(self, data: str, box_size: int = 1) -> str:
        try:
            qr = qrcode.QRCode(
                version=1,
                error_correction=qrcode.constants.ERROR_CORRECT_L,
                box_size=box_size,
                border=2,
            )
            qr.add_data(data)
            qr.make(fit=True)

            matrix = qr.get_matrix()
            lines = []
            for row in matrix:
                line = "".join(["██" if cell else "  " for cell in row])
                lines.append(line)

            return "\n".join(lines)

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to generate ASCII QR code: {e}")
            return "[QR Code generation failed]"

    def _save_qr_image(self, data: str, filename: str) -> Path:
        try:
            qr = qrcode.QRCode(
                version=1,
                error_correction=qrcode.constants.ERROR_CORRECT_M,
                box_size=10,
                border=4,
            )
            qr.add_data(data)
            qr.make(fit=True)

            img = qr.make_image(fill_color="black", back_color="white")

            img_path = self.config_dir / filename
            with _setup_private_file(img_path) as output:
                img.save(output, format="PNG")

            get_module_logger(__name__).debug(f"QR code image saved: {img_path}")
            return img_path

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to save QR code image: {e}")
            raise NetworkError(f"QR code save failed: {e}")

    async def start_setup_ap(
        self,
        max_retries: int = 3,
        skip_pin_rotation: bool = False,
        force_for_wifi_config: bool = False,
    ) -> dict[str, Any]:
        get_module_logger(__name__).info(
            "🔧 Starting Setup Access Point (REACTIVE mode)..."
        )

        if hasattr(self, "wifi_manager"):
            if not await self.wifi_manager.request_interface_for_setup_ap():
                raise NetworkError("Failed to acquire WiFi interface for Setup AP")

        last_error = None
        for attempt in range(max_retries):
            try:
                if attempt > 0:
                    get_module_logger(__name__).info(
                        f"🔧 Retrying Setup Access Point start (attempt {attempt + 1}/{max_retries})..."
                    )
                else:
                    get_module_logger(__name__).info(
                        "🔧 Configuring Setup Access Point..."
                    )

                result = await self._start_setup_ap_internal(
                    skip_pin_rotation=skip_pin_rotation,
                    force_for_wifi_config=force_for_wifi_config,
                )

                if hasattr(self, "wifi_manager"):
                    await self.wifi_manager.notify_ap_started(
                        "setup",
                        {"ssid": result.get("ssid"), "interface": self.setup_interface},
                    )

                return result

            except NetworkError as e:
                last_error = e
                if attempt < max_retries - 1:
                    get_module_logger(__name__).warning(
                        f"⚠️  Setup AP start failed (attempt {attempt + 1}/{max_retries}): {e}"
                    )
                    get_module_logger(__name__).info("   Diagnosing issue...")
                    await asyncio.sleep(0.1)
                else:
                    get_module_logger(__name__).error(
                        f"❌ Setup AP failed after {max_retries} attempts"
                    )
                    raise last_error
        raise NetworkError(f"Setup AP not started (max_retries={max_retries})")

    async def _start_setup_ap_internal(
        self, skip_pin_rotation: bool = False, force_for_wifi_config: bool = False
    ) -> dict[str, Any]:
        info = None
        radio_started = False
        try:
            if self.ap_info and self.ap_info.status is APStatus.RUNNING:
                if await self.probe_setup_ap_radio():
                    return await self._reuse_setup_ap(
                        self.ap_info,
                        rearm_onboarding=not (
                            skip_pin_rotation or force_for_wifi_config
                        ),
                    )
                get_module_logger(__name__).info(
                    "Stored Setup AP state has no matching hostapd process"
                )
                await self._persist_setup_ap_status(self.ap_info, APStatus.ERROR)
            if await self.is_admin_configured():
                if not force_for_wifi_config:
                    raise NetworkError(
                        "Admin is already configured - Setup AP not needed"
                    )
                get_module_logger(__name__).info(
                    "Admin configured but forcing Setup AP start for WiFi configuration"
                )
            await self._prepare_setup_interface()
            info = await self._prepare_setup_ap_info()
            self.ap_info = info
            await self._persist_setup_ap_status(info)
            setup_id = info.setup_id
            if setup_id is None:
                raise NetworkError("Setup AP request identifier missing")
            await self._publish_first_run_setup_request(setup_id)
            await self._create_hostapd_config(info.ssid, info.password)
            result = await self._build_setup_ap_assets(info)
            if not await self._execute_ap_control("start", info.ssid, info.password):
                raise NetworkError("Failed to start Setup AP")
            radio_started = True
            if await self._install_setup_portal_firewall() is not True:
                raise NetworkError("Setup AP firewall installation not acknowledged")
            await self._persist_setup_ap_status(info, APStatus.RUNNING)
            await self._start_setup_ap_runtime(info, setup_id, skip_pin_rotation)
            await self._log_setup_ap_started(info)
            return result
        except asyncio.CancelledError:
            await self._record_setup_ap_start_error(info, radio_started)
            raise
        except Exception as exc:
            await self._record_setup_ap_start_error(info, radio_started)
            raise NetworkError(f"Setup AP start failed: {exc}") from exc

    async def probe_setup_ap_radio(self) -> bool:
        script = self.scripts_dir / "setup-ap-control.sh"
        code, output, _ = await run_command_with_timeout(
            ["doas", str(script), "probe"], timeout=5.0
        )
        state = output.strip()
        if code != 0 or state not in (b"running", b"stopped"):
            raise NetworkError("Setup AP radio state could not be determined")
        return state == b"running"

    async def _persist_setup_ap_status(
        self, info: SetupAPInfo, status: APStatus | None = None
    ) -> None:
        record = info.to_dict()
        if status is not None:
            record["status"] = status.value
        if await db.set(self.setup_ap_info_key, record) is not True:
            raise NetworkError("Setup AP status write not acknowledged")
        if status is not None:
            info.status = status

    async def _record_setup_ap_start_error(
        self, info: SetupAPInfo | None, radio_started: bool
    ) -> None:
        log = get_module_logger(__name__)
        log.error("Failed to start Setup AP")
        if info is None or self.ap_info is not info:
            return
        info.status = APStatus.ERROR
        if radio_started:
            try:
                if not await self._execute_ap_control("stop"):
                    log.error("Setup AP radio stop was not acknowledged")
            except Exception:
                log.exception("Failed to stop Setup AP radio after start error")
        try:
            await self._persist_setup_ap_status(info)
        except Exception:
            log.exception("Failed to publish Setup AP error state")

    async def _reuse_setup_ap(
        self, info: SetupAPInfo, *, rearm_onboarding: bool
    ) -> dict[str, Any]:
        get_module_logger(__name__).warning("Setup AP is already running")

        if rearm_onboarding and (
            self.pin_rotation_task is None or self.pin_rotation_task.done()
        ):
            setup_id = info.setup_id
            if setup_id:
                try:
                    from ...infrastructure.setup.pin_manager import (
                        setup_pin_manager,
                    )

                    self.pin_rotation_task = asyncio.create_task(
                        setup_pin_manager.start_pin_rotation(setup_id)
                    )
                    get_module_logger(__name__).info(
                        f"Restarted PIN rotation for existing setup: {setup_id}"
                    )
                except Exception as pin_error:
                    get_module_logger(__name__).error(
                        f"Failed to restart PIN rotation: {pin_error}"
                    )

        if rearm_onboarding:
            await self._start_setup_listeners()

        result = info.to_dict()
        result["success"] = True
        result["setup_url"] = f"https://{self.setup_ip}:8443"
        result["timeout_minutes"] = self.setup_timeout_minutes
        return result

    async def _prepare_setup_interface(self) -> None:
        if not await asyncio.to_thread(self._check_wifi_control_ready):
            get_module_logger(__name__).warning(
                f"⚠️  WiFi control service not ready, waiting up to {self.wifi_control_ready_wait}s..."
            )
            for attempt in range(self.wifi_control_ready_wait):
                await asyncio.sleep(1)
                if await asyncio.to_thread(self._check_wifi_control_ready):
                    get_module_logger(__name__).info(
                        f"✅ WiFi control service ready after {attempt + 1}s"
                    )
                    break
            else:
                get_module_logger(__name__).warning(
                    f"⚠️  WiFi control service still not ready after {self.wifi_control_ready_wait}s"
                )
                get_module_logger(__name__).warning(
                    "   Continuing with interface detection anyway..."
                )

        if not self.setup_interface:
            get_module_logger(__name__).error(
                "❌ CRITICAL: Wireless interface not detected!"
            )
            get_module_logger(__name__).error(
                "   initialize() should have set setup_interface"
            )
            get_module_logger(__name__).error("   Attempting emergency detection...")
            self.setup_interface = await asyncio.to_thread(
                self._detect_wireless_interface
            )
            if not self.setup_interface or self.setup_interface == "wlan0":
                if not os.path.exists("/sys/class/net/wlan0"):
                    get_module_logger(__name__).warning(
                        "Wireless interface /sys/class/net/wlan0 not found"
                    )

    async def _prepare_setup_ap_info(self) -> SetupAPInfo:
        if not await self._generate_setup_ap_certificate():
            get_module_logger(__name__).warning(
                "Failed to generate Setup AP certificate. WebAuthn may be unavailable."
            )
        ssid, password = self._generate_ap_credentials()

        best_channel = await self._find_best_channel(self.setup_interface)

        setup_id = secrets.token_urlsafe(16)

        return SetupAPInfo(
            ssid=ssid,
            password=password,
            ip_address=self.setup_ip,
            status=APStatus.STARTING,
            started_at=datetime.now(UTC),
            expires_at=None,
            interface=self.setup_interface,
            channel=best_channel,
            setup_id=setup_id,
        )

    async def _publish_first_run_setup_request(self, setup_id: str) -> None:
        request_ttl = first_run_setup_request_ttl_seconds()
        first_run_setup_request = QRSetupRequest(
            device_info={
                "hostname": "first-run-setup",
                "ip_address": self.setup_ip,
                "setup_type": "first_run_captive_portal",
            },
            ip_address=self.setup_ip,
            expires_at=datetime.now(UTC) + timedelta(seconds=request_ttl),
        )
        first_run_setup_request.request_id = setup_id

        if (
            await db.set(
                f"setup_request:{setup_id}",
                first_run_setup_request.model_dump(),
                expire=request_ttl,
            )
            is not True
        ):
            raise NetworkError("Setup request write not acknowledged")

        challenge_nonce = secrets.token_urlsafe(32)
        if (
            await db.set(
                f"setup_challenge:{setup_id}",
                {
                    "nonce": challenge_nonce,
                    "admin_username": _get_system_value("ADMIN_USERNAME", "admin"),
                    "created_at": datetime.now(UTC).isoformat(),
                },
                expire=request_ttl,
            )
            is not True
        ):
            raise NetworkError("Setup challenge write not acknowledged")
        get_module_logger(__name__).info(
            f"Created setup_request and setup_challenge for first-run: {setup_id}"
        )

    async def _build_setup_ap_assets(self, info: SetupAPInfo) -> dict[str, Any]:
        assets = asyncio.create_task(
            asyncio.to_thread(self._prepare_setup_ap_assets, info)
        )
        try:
            return await asyncio.shield(assets)
        except asyncio.CancelledError:
            with contextlib.suppress(Exception):
                await assets
            raise

    def _prepare_setup_ap_assets(self, info: SetupAPInfo) -> dict[str, Any]:
        ssid, password = info.ssid, info.password
        get_module_logger(__name__).info("📱 Generating QR codes...")

        wifi_qr_data = f"WIFI:T:WPA;S:{ssid};P:{password};H:false;;"
        wifi_qr_ascii = self._generate_qr_ascii(wifi_qr_data)

        setup_url = f"https://{self.setup_ip}:8443"
        url_qr_data = setup_url
        url_qr_ascii = self._generate_qr_ascii(url_qr_data)

        try:
            wifi_qr_img = self._save_qr_image(wifi_qr_data, "setup-wifi-qr.png")
            url_qr_img = self._save_qr_image(url_qr_data, "setup-url-qr.png")
            get_module_logger(__name__).info(
                f"✅ QR code images saved: {wifi_qr_img}, {url_qr_img}"
            )
        except Exception as qr_error:
            get_module_logger(__name__).warning(f"Failed to save QR images: {qr_error}")
            wifi_qr_img = None
            url_qr_img = None

        self._save_setup_ap_credentials(info, wifi_qr_img, url_qr_img)
        return {
            "success": True,
            "ssid": ssid,
            "password": password,
            "ip_address": self.setup_ip,
            "setup_url": setup_url,
            "timeout_minutes": self.setup_timeout_minutes,
            "expires_at": None,
            "wifi_qr_data": wifi_qr_data,
            "url_qr_data": url_qr_data,
            "wifi_qr_ascii": wifi_qr_ascii,
            "url_qr_ascii": url_qr_ascii,
            "wifi_qr_image": str(wifi_qr_img) if wifi_qr_img else None,
            "url_qr_image": str(url_qr_img) if url_qr_img else None,
        }

    def _save_setup_ap_credentials(
        self, info: SetupAPInfo, wifi_qr_img: Path | None, url_qr_img: Path | None
    ) -> None:
        credentials_file = Path("/etc/gadnet/setup-ap-credentials.txt")
        content = (
            f"WiFi SSID: {info.ssid}\nWiFi Password: {info.password}\n"
            "\n📱 QR CODES FOR EASY SETUP:\n"
        )
        if wifi_qr_img:
            content += f"   WiFi QR (auto-connect): {wifi_qr_img}\n"
        if url_qr_img:
            content += f"   Setup URL QR:           {url_qr_img}\n"
        content += (
            "\n⚠️ This AP will AUTO-SHUTDOWN after admin configuration\n"
            "⚠️ REQUIRES PHONE: Scan QR code with your mobile device\n\n"
            f"Setup URL: https://{self.setup_ip}:8443/captive-portal/portal\n"
            f"OR: https://setup.{router_hostname()}:8443/captive-portal/portal\n"
            "⚠️ NOTE: Accept the certificate warning in browser (signed by gadnet CA)\n"
            f"Started: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
        )
        try:
            with _setup_private_file(credentials_file) as output:
                output.write(content.encode("utf-8"))
            get_module_logger(__name__).info(
                "Setup AP credentials saved to %s", credentials_file
            )
        except OSError as exc:
            get_module_logger(__name__).warning(
                f"Failed to save credentials to file: {exc}"
            )

    async def _start_setup_ap_runtime(
        self, info: SetupAPInfo, setup_id: str, skip_pin_rotation: bool
    ) -> None:
        ssid, password = info.ssid, info.password
        asyncio.create_task(  # noqa: RUF006
            self._notify_boot_display_wifi_after_stage2(ssid, password),
            name="boot-display-wifi-deferred",
        )
        if skip_pin_rotation:
            get_module_logger(__name__).info(
                "   HTTP captive listener and TLS probe deferred to the uvicorn "
                "event loop (lifespan PHASE 1.8)"
            )
        else:
            await self._start_setup_listeners()

        if self.monitor_task is None or self.monitor_task.done():
            self.monitor_task = asyncio.create_task(self._monitor_ap_timeout())

        if not skip_pin_rotation:
            try:
                from ...infrastructure.setup.pin_manager import setup_pin_manager

                if self.pin_rotation_task and not self.pin_rotation_task.done():
                    self.pin_rotation_task.cancel()
                    try:
                        await self.pin_rotation_task
                    except asyncio.CancelledError as _silent_err:
                        _audit_silent_logger.debug(
                            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                        )
                self.pin_rotation_task = None

                self.pin_rotation_task = asyncio.create_task(
                    setup_pin_manager.start_pin_rotation(setup_id)
                )
                get_module_logger(__name__).info(
                    f"Started PIN rotation for setup: {setup_id}"
                )
            except Exception as pin_error:
                get_module_logger(__name__).error(
                    f"Failed to start PIN rotation: {pin_error}"
                )
        else:
            get_module_logger(__name__).info(
                f"Skipping PIN rotation for setup: {setup_id} (will start in uvicorn event loop)"
            )

    async def _log_setup_ap_started(self, info: SetupAPInfo) -> None:
        log = get_module_logger(__name__)
        log.info(
            "Setup WiFi Access Point started. SSID: %s, IP: %s",
            info.ssid,
            self.setup_ip,
        )
        log.info("Setup portal: https://%s:8443/captive-portal/portal", self.setup_ip)
        log.info(
            "Setup portal: https://setup.%s:8443/captive-portal/portal",
            router_hostname(),
        )
        lan_ip = await self._detect_lan_ip()
        if lan_ip:
            log.info("Wired setup portal: http://%s/captive-portal/portal", lan_ip)

    def _setup_iface_rules_apply(self) -> bool:
        return self.setup_ap_mode != "bridged"

    async def _nft_apply_part(self, part: str, build) -> bool:
        return await self._nft_apply_parts(part, lambda: {part: build()})

    async def _nft_apply_parts(self, label: str, build) -> bool:
        try:
            parts = build()
        except ValueError as exc:
            get_module_logger(__name__).warning(
                f"Setup AP nft part '{label}' skipped: {exc}"
            )
            return False
        try:
            await setup_ap_nft.apply_parts(parts)
        except Exception as exc:
            get_module_logger(__name__).warning(
                f"Setup AP nft part '{label}' not applied: {exc}"
            )
            return False
        return True

    async def _nft_delete_shell_stage1(self, tags: tuple[str, ...]) -> int:
        try:
            n = await setup_ap_nft.delete_shell_stage1_rules(tags)
        except Exception as exc:
            get_module_logger(__name__).warning(
                f"Shell Stage 1 nft rule removal failed: {exc}"
            )
            return 0
        if n:
            get_module_logger(__name__).info(
                f"Removed {n} shell Stage 1 nft rule(s) (first_boot / setup_mode)"
            )
        return n

    async def _nft_clear_parts(self, *parts: str) -> bool:
        try:
            await setup_ap_nft.clear_parts(parts)
        except Exception as exc:
            get_module_logger(__name__).warning(
                f"Setup AP nft parts {', '.join(parts)} not flushed: {exc}"
            )
            return False
        get_module_logger(__name__).info(
            f"Flushed Setup AP nft parts: {', '.join(parts)}"
        )
        return True

    async def _nft_install_setup_portal_firewall(self) -> bool:
        lan_iface = _get_system_value("BRIDGE_LAN", "br-lan")
        if lan_iface and await self._nft_has_shell_setup_rules():
            lan_iface = None
        if not lan_iface and not self._setup_iface_rules_apply():
            return True
        return await self._nft_apply_parts(
            "portal", lambda: self._build_nft_setup_portal_parts(lan_iface)
        )

    async def _nft_has_shell_setup_rules(self) -> bool:
        try:
            return await setup_ap_nft.setup_mode_rules_present()
        except Exception as exc:
            _audit_silent_logger.debug("SETUP_MODE nft probe failed", exc_info=exc)
            return False

    def _build_nft_setup_portal_parts(
        self, lan_iface: str | None
    ) -> dict[str, dict[str, list[str]]]:
        parts = {}
        if self._setup_iface_rules_apply():
            if not self.setup_interface:
                raise ValueError("Setup AP interface is unknown")
            parts[setup_ap_nft.PART_IFACE] = setup_ap_nft.iface_rules(
                self.setup_interface,
                self.setup_ip,
                _get_system_value("CERT_PROBE_PORT", "8444"),
            )
            parts[setup_ap_nft.PART_ROUTED] = setup_ap_nft.routed_rules(
                self.setup_interface,
                self.setup_network,
                self._nft_read_lan_setup_iface(),
            )
        if lan_iface:
            parts[setup_ap_nft.PART_LAN] = setup_ap_nft.lan_rules(
                lan_iface,
                _get_system_value("ROUTER_IP", "192.168.1.1"),
                _setup_lan_input_ports(),
            )
            parts[setup_ap_nft.PART_LAN_PERMIT] = setup_ap_nft.lan_permit_rules(
                lan_iface
            )
        return parts

    async def _nft_refresh_zone_dispatch(self) -> bool:
        log = get_module_logger(__name__)
        try:
            if not await self.is_admin_configured():
                log.debug("Zone dispatch refresh skipped: admin flag not set yet")
                return False
            from api.network.zones import zone_manager

            svc = getattr(zone_manager, "_firewall_svc", None)
            if svc is None:
                log.info("Zone dispatch refresh skipped: zone firewall not initialised")
                return False
            await svc.nft_refresh_shared_chains()
        except Exception as exc:
            log.warning(f"Zone dispatch refresh after setup failed: {exc}")
            return False
        log.info("Zone dispatch rewritten for Stage 2 (first-boot permits dropped)")
        return True

    @staticmethod
    def _nft_read_lan_setup_iface() -> str | None:
        path = _get_system_value(
            "SETUP_AP_LAN_IFACE_FILE", "/var/run/gadnet/setup-ap-lan-iface"
        )
        try:
            with open(str(path), encoding="utf-8") as fh:
                value = fh.read().strip()
        except OSError:
            return None
        return value or None

    async def _nft_stop_setup_ap_firewall(self) -> None:
        await self._nft_clear_parts(*setup_ap_nft.PARTS)
        await self._nft_delete_shell_stage1(setup_ap_nft.STOP_SHELL_TAGS)
        await self._nft_refresh_zone_dispatch()
        try:
            from api.network.captive_portal.setup_https_grant import (
                flush_grant_set,
            )

            await flush_grant_set()
        except Exception as grant_exc:
            _audit_silent_logger.debug(
                "setup HTTPS grant flush failed", exc_info=grant_exc
            )
        self._lan_setup_interface = None
        get_module_logger(__name__).info(
            "Removed nft Setup AP rules (br-lan, setup interface, post-registration) "
            "and the shell's SETUP_MODE / first_boot permits"
        )

    async def _nft_finalize_sweep(self) -> int:
        swept = (
            setup_ap_nft.PART_LAN,
            setup_ap_nft.PART_LAN_PERMIT,
            setup_ap_nft.PART_IFACE,
        )
        held = 0
        for part in swept:
            for hook in setup_ap_nft.part_hooks(part):
                try:
                    held += len(
                        await setup_ap_nft.nft.list_chain(
                            setup_ap_nft.sub_chain(hook, part)
                        )
                    )
                except Exception as list_exc:
                    _audit_silent_logger.debug(
                        "Setup AP nft listing failed", exc_info=list_exc
                    )
        await self._nft_clear_parts(*swept)
        held += await self._nft_delete_shell_stage1(setup_ap_nft.FINALIZE_SHELL_TAGS)
        await self._nft_refresh_zone_dispatch()
        return held

    async def _install_setup_portal_firewall(self) -> bool:
        try:
            return await self._nft_install_setup_portal_firewall()
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Failed to install nftables Setup AP rules: %s", exc
            )
            return False

    async def _remove_setup_iface_rules(self) -> None:
        await self._nft_clear_parts(setup_ap_nft.PART_IFACE)

    async def revoke_post_registration_internet(self) -> None:
        if not await self._nft_clear_parts(setup_ap_nft.PART_POSTREG):
            raise NetworkError("Could not revoke Setup AP post-registration rules")

    async def _setup_ap_stop_allowed(self, reason: str) -> bool:
        if reason in {
            "admin_configured",
            "admin_on_lan",
            "setup_complete",
            "setup_complete_restart",
        }:
            return True
        try:
            if await self.is_admin_configured():
                return True
            get_module_logger(__name__).warning(
                "Refusing to stop Setup AP (reason=%s) -- admin not configured", reason
            )
        except Exception:
            get_module_logger(__name__).warning(
                "Cannot verify admin status, refusing to stop Setup AP (reason=%s)",
                reason,
            )
        return False

    async def _remove_stopped_setup_firewall(self) -> None:
        await self._nft_stop_setup_ap_firewall()

    async def _reconcile_http_listener_after_setup(self) -> None:
        try:
            from ..captive_portal.server_manager import (
                ensure_captive_http_listener,
                http_server_manager,
            )

            if http_server_manager.is_running:
                await http_server_manager.stop()
                get_module_logger(__name__).info("Stopped HTTP server (port 80)")
            await ensure_captive_http_listener()
        except Exception as exc:
            get_module_logger(__name__).debug("HTTP server stop failed: %s", exc)

    async def _cancel_setup_ap_tasks(self) -> None:
        for attribute, label in (
            ("monitor_task", "monitor"),
            ("pin_rotation_task", "PIN rotation"),
        ):
            task = getattr(self, attribute)
            if task is None or task.done():
                continue
            task.cancel()
            try:
                await task
            except asyncio.CancelledError as exc:
                _audit_silent_logger.debug("Setup %s cancelled", label, exc_info=exc)
            if label == "PIN rotation":
                get_module_logger(__name__).info("PIN rotation stopped")

    async def _record_setup_ap_stopped(self, skip_state_notify: bool) -> None:
        assert self.ap_info is not None
        self.ap_info.status = APStatus.STOPPED
        await db.set(self.setup_ap_info_key, self.ap_info.to_dict(), expire=3600)
        if not skip_state_notify and getattr(self, "wifi_manager", None):
            try:
                await self.wifi_manager.notify_ap_stopped("setup")
            except Exception as exc:
                get_module_logger(__name__).warning(
                    "Failed to notify WiFiStateManager: %s", exc
                )
        self.ap_info = None

    def _remove_setup_secrets(self) -> None:
        credentials_file = Path("/etc/gadnet/setup-ap-credentials.txt")
        if credentials_file.exists() and credentials_file.is_file():
            try:
                credentials_file.unlink()
                get_module_logger(__name__).info("✅ Setup AP credentials file removed")
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Failed to remove credentials file: {e}"
                )
        elif credentials_file.exists() and not credentials_file.is_file():
            get_module_logger(__name__).warning(
                f"Credentials path exists but is not a regular file: {credentials_file}"
            )

        qr_files = ["setup-wifi-qr.png", "setup-url-qr.png"]
        for qr_file in qr_files:
            qr_path = self.config_dir / qr_file
            if qr_path.exists():
                try:
                    qr_path.unlink()
                    get_module_logger(__name__).debug(f"Removed QR image: {qr_file}")
                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"Failed to remove QR image {qr_file}: {e}"
                    )

    def _mark_setup_complete(self, reason: str) -> bool:
        setup_marker = self.config_dir / ".setup-complete"
        marker_just_written = False
        if not setup_marker.exists():
            try:
                setup_marker.write_text(
                    f"completed={datetime.now(UTC).isoformat()}\nreason={reason}\n"
                )
                marker_just_written = True
                get_module_logger(__name__).info(
                    f"Created {setup_marker} marker for init.d scripts"
                )
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Failed to create setup-complete marker: {e}"
                )
        return marker_just_written

    async def _finalize_setup_dns(self, reason: str) -> None:
        marker_written = await asyncio.to_thread(self._mark_setup_complete, reason)
        if not await self._stop_unified_pre_admin_dnsmasq():
            get_module_logger(__name__).warning(
                "DNS handoff unconfirmed after stopping Setup AP"
            )
        elif not await self._cleanup_system_dnsmasq_captive_entries():
            get_module_logger(__name__).warning(
                "Captive DNS cleanup unconfirmed after stopping Setup AP"
            )
        if marker_written:
            await self._commit_lbu_or_defer("TBA-H-01 stop_setup_ap finalize")

    async def _record_setup_ap_stop_error(self) -> None:
        if self.ap_info is None:
            return
        self.ap_info.status = APStatus.ERROR
        try:
            if await db.set(self.setup_ap_info_key, self.ap_info.to_dict()) is not True:
                get_module_logger(__name__).warning(
                    "Setup AP stop error state was not confirmed by storage"
                )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Could not store Setup AP stop error state: %s", exc
            )

    async def stop_setup_ap(
        self, reason: str = "admin_configured", skip_state_notify: bool = False
    ) -> bool:
        if not await self._setup_ap_stop_allowed(reason):
            return False
        try:
            get_module_logger(__name__).info(
                "Stopping Setup Access Point (reason: %s)...", reason
            )
            if not self.ap_info:
                get_module_logger(__name__).warning("No Setup AP info found")
                return True
            self.ap_info.status = APStatus.STOPPING
            await self.revoke_post_registration_internet()
            await db.set(self.setup_ap_info_key, self.ap_info.to_dict())
            await self._remove_setup_iface_rules()
            await self._remove_stopped_setup_firewall()
            await self._reconcile_http_listener_after_setup()
            if await self._execute_ap_control("stop") is not True:
                get_module_logger(__name__).error("Failed to stop Setup AP via script")
                await self._record_setup_ap_stop_error()
                return False
            await self._cancel_setup_ap_tasks()
            await self._record_setup_ap_stopped(skip_state_notify)
            await asyncio.to_thread(self._remove_setup_secrets)
            await self._finalize_setup_dns(reason)
            get_module_logger(__name__).info(
                "Setup AP stopped successfully (reason: %s)", reason
            )
            return True
        except asyncio.CancelledError:
            await self._record_setup_ap_stop_error()
            raise
        except Exception as exc:
            get_module_logger(__name__).error("Error stopping Setup AP: %s", exc)
            await self._record_setup_ap_stop_error()
            return False

    async def get_ap_status(self) -> dict[str, Any]:
        try:
            if not self.ap_info:
                ap_data = await db.get(self.setup_ap_info_key)
                if ap_data:
                    self.ap_info = SetupAPInfo.from_dict(ap_data)

            if not self.ap_info:
                return {
                    "active": False,
                    "status": "stopped",
                    "message": "Setup AP not active",
                }

            if self.ap_info.expires_at and datetime.now(UTC) > self.ap_info.expires_at:
                admin_done = await self.is_admin_configured()
                wifi_done = (
                    await self.is_main_wifi_configured() if admin_done else False
                )
                if admin_done and wifi_done:
                    await self.stop_setup_ap(reason="timeout")
                    return {
                        "active": False,
                        "status": "expired",
                        "message": "Setup AP expired",
                    }
                self.ap_info.expires_at = None
                await db.set(self.setup_ap_info_key, self.ap_info.to_dict())
                get_module_logger(__name__).warning(
                    "Setup AP timeout ignored -- %s",
                    (
                        "main WiFi not configured yet, the operator may still be "
                        "connected through it"
                        if admin_done
                        else "admin not yet configured"
                    ),
                )

            return {
                "active": self.ap_info.status == APStatus.RUNNING,
                "status": self.ap_info.status.value,
                "ssid": self.ap_info.ssid,
                "ip_address": self.ap_info.ip_address,
                "started_at": (
                    self.ap_info.started_at.isoformat()
                    if self.ap_info.started_at
                    else None
                ),
                "expires_at": (
                    self.ap_info.expires_at.isoformat()
                    if self.ap_info.expires_at
                    else None
                ),
                "interface": self.ap_info.interface,
            }

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting AP status: {e}")
            return {"active": False, "status": "error", "message": str(e)}

    async def _create_hostapd_config(self, ssid: str, password: str) -> None:
        bridge_line = (
            f"bridge={_get_system_value('BRIDGE_LAN', 'br-lan')}\n"
            if self.setup_ap_mode == "bridged"
            else ""
        )

        from ...core.config import get_config

        setup_ap_isolate = "1" if get_config().network.AP_ISOLATION else "0"
        setup_ap_country = _get_system_value("WIFI_COUNTRY", "PL")
        try:
            config_content = self._render_setup_hostapd_config(
                ssid, password, bridge_line, setup_ap_isolate, setup_ap_country
            )

            get_module_logger(__name__).debug(
                f"Writing hostapd config to {self.hostapd_config_path} via gadnet-priv"
            )
            try:
                await priv_write_async(
                    str(self.hostapd_config_path),
                    config_content.encode(),
                    mode="600",
                    timeout=10.0,
                )
            except Exception as e:
                error_msg = f"Failed to write hostapd config via gadnet-priv: {e}"
                get_module_logger(__name__).error(error_msg)
                raise OSError(error_msg) from e

            get_module_logger(__name__).debug(
                f"Created hostapd config: {self.hostapd_config_path}"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to create hostapd config: {e}")
            raise NetworkError(f"hostapd config creation failed: {e}")

    def _render_setup_hostapd_config(
        self,
        ssid: str,
        password: str,
        bridge_line: str,
        setup_ap_isolate: str,
        setup_ap_country: str,
    ) -> str:
        return f"""# Temporary Setup AP Configuration - gadnet.pl
# Generated: {datetime.now(UTC).isoformat()}
# Security: WPA2/WPA3 Transition Mode (supports both old and new devices)
# Setup AP mode: {self.setup_ap_mode}

interface={self.setup_interface}
{bridge_line}driver=nl80211

# Zero Trust: never relay frames between enrollment clients. Does not affect
# station-to-router traffic, so the captive portal stays reachable.
ap_isolate={setup_ap_isolate}

ssid={ssid}

# SSID Broadcast - REQUIRED for phones to see the network
# 0 = broadcast SSID (visible), 1 = hide SSID
ignore_broadcast_ssid=0

# Country code - required by some drivers. Kept in step with the
# regulatory domain init.d/gadnet sets before hostapd starts.
country_code={setup_ap_country}
ieee80211d=1

# Hardware - 2.4GHz with 802.11n
hw_mode=g
channel={self.ap_info.channel if self.ap_info else 6}
ieee80211n=1
wmm_enabled=1

# Security - WPA2/WPA3 Transition Mode
# Reference: https://w1.fi/cgit/hostap/plain/hostapd/hostapd.conf
# WPA-PSK = WPA2-Personal (listed first for compatibility with older devices)
# SAE = WPA3-Personal (Simultaneous Authentication of Equals)
# Order matters: WPA-PSK first ensures older iPhones/Android fall back to WPA2
wpa=2
wpa_passphrase={password}
wpa_key_mgmt=WPA-PSK
wpa_pairwise=CCMP
rsn_pairwise=CCMP

# IEEE 802.11w - Management Frame Protection (MFP)
# 0 = disabled, 1 = optional, 2 = required
# SECURITY (audit 01d-setup-ap.md Critical): ieee80211w=0 left the most
# security-critical AP the router broadcasts exposed to deauth attacks during
# WebAuthn enrollment. IEEE 802.11-2020 §12.5.7 and Wi-Fi Alliance WPA3 v3.0
# §3.2 mandate ≥1. Setting to 1 (optional) protects PMF-capable clients while
# keeping the iPhone 15 iOS 17+ WPA2 fallback functional.
ieee80211w=1

# SAE configuration intentionally left off to preserve the WPA2-only fallback
# path for iPhone 15 iOS 17+ (WPA2/WPA3 transition with ieee80211w=1 still
# caused iOS 17 association failures). With ieee80211w=1 the WPA2 clients that
# support PMF get protection; legacy clients still associate.
#
# To upgrade to full WPA3 in the future, enable transition mode:
# wpa_key_mgmt=WPA-PSK SAE
# ieee80211w=2
# sae_require_mfp=1
# sae_pwe=2
# sae_groups=19

# Authentication algorithms
# 1 = Open System only (recommended, Shared Key is deprecated)
auth_algs=1

# Logging
logger_syslog=-1
logger_syslog_level=2
logger_stdout=-1
logger_stdout_level=2

# Other
ctrl_interface=/var/run/hostapd
ctrl_interface_group=0
"""

    async def _create_dnsmasq_config(self) -> None:
        lan_interface = await self._detect_lan_setup_interface()
        if lan_interface:
            self._lan_setup_interface = lan_interface
        get_module_logger(__name__).debug(
            "Skipped per-Setup-AP dnsmasq config - unified pre-admin "
            "dnsmasq at /etc/dnsmasq-gadnet-setup.conf covers wlan0"
        )

    async def _execute_ap_control(
        self, action: str, ssid: str = "", password: str = ""
    ) -> bool:
        logger = get_module_logger(__name__)
        try:
            script_path = self.scripts_dir / "setup-ap-control.sh"
            if not script_path.exists():
                logger.error("Setup AP control script not found: %s", script_path)
                return False

            cmd = ["doas", str(script_path), action]
            if action == "start":
                cmd.append(ssid)

            env = os.environ.copy()
            if self.setup_interface:
                env["SETUP_AP_INTERFACE"] = self.setup_interface
            if action in ("start", "restart") and password:
                env["SETUP_AP_PASSWORD"] = password

            logger.debug("Running Setup AP control action %s", action)
            try:
                return_code, stdout, stderr = await run_command_with_timeout(
                    cmd, timeout=30.0, env=env
                )
            except TimeoutError:
                logger.error("Setup AP control script timed out")
                return False

            if return_code == 0:
                logger.debug("Setup AP %s successful", action)
                return True

            error = stderr.decode(errors="replace").strip() if stderr else ""
            output = stdout.decode(errors="replace").strip() if stdout else ""
            secret = env.get("SETUP_AP_PASSWORD")
            if secret:
                error = error.replace(secret, "[redacted]")
                output = output.replace(secret, "[redacted]")

            logger.critical(
                "Setup AP %s failed (exit %d): %s; stdout=%s; stderr=%s",
                action,
                return_code,
                self._ap_control_diagnostic(error),
                output,
                error,
            )
            return False
        except Exception as exc:
            logger.error("Error executing AP control script: %s", exc)
            return False

    @staticmethod
    def _ap_control_diagnostic(error: str) -> str:
        message = error.lower()
        if "operation not permitted" in message or "permission denied" in message:
            return "Check the installed doas rule for setup-ap-control.sh"
        if "interface" in message and ("not found" in message or "missing" in message):
            return "Check the configured Wi-Fi interface and the output of iw dev"
        if "not found" in message:
            return "Check that the required Setup AP packages are installed"
        return "Check the Setup AP and hostapd OpenRC service logs"

    async def _notify_boot_display_wifi_after_stage2(
        self, ssid: str, password: str
    ) -> None:
        marker = Path("/etc/gadnet/.first-boot-completed")
        poll_interval_secs = 2.0
        max_wait_secs = 30 * 60
        start = time.monotonic()
        timed_out = False
        while not marker.exists():
            if time.monotonic() - start >= max_wait_secs:
                timed_out = True
                break
            await asyncio.sleep(poll_interval_secs)

        if timed_out:
            get_module_logger(__name__).error(
                "Stage 2 marker %s missing after %ss - "
                "blocking WiFi QR and signalling ERROR to boot-display",
                marker,
                max_wait_secs,
            )
            await self._notify_boot_display_error(
                code="stage2_incomplete",
                phase="first-boot-stage2",
                reason=(
                    f"Stage 2 did not complete within {max_wait_secs}s. "
                    "Check /var/log/gadnet/fbs2.log for the failing phase."
                ),
            )
            return

        get_module_logger(__name__).info(
            "Stage 2 complete - releasing WiFi QR to boot-display"
        )
        await self._notify_boot_display_wifi(ssid, password)

    async def _notify_boot_display_error(
        self, code: str, phase: str, reason: str
    ) -> None:
        import errno

        get_module_logger(__name__).error(
            "Sending ERROR frame to boot-display: code=%s phase=%s (pid %s)",
            code,
            phase,
            os.getpid(),
        )
        _fifo_path = "/run/gadnet/boot-display.fifo"
        if not os.path.exists(_fifo_path):
            get_module_logger(__name__).warning(
                "boot-display FIFO not found at %s - ERROR frame not sent",
                _fifo_path,
            )
            return
        safe_code = code.replace(":", "_").replace("\n", " ")
        safe_phase = phase.replace(":", "_").replace("\n", " ")
        safe_reason = reason.replace("\n", " ")
        message = f"ERROR:{safe_code}:{safe_phase}:{safe_reason}\n"
        for _attempt in range(5):
            try:
                fd = os.open(_fifo_path, os.O_WRONLY | os.O_NONBLOCK)
                try:
                    os.write(fd, message.encode("utf-8"))
                finally:
                    os.close(fd)
                return
            except OSError as exc:
                if exc.errno == errno.ENXIO:
                    await asyncio.sleep(0.2)
                    continue
                get_module_logger(__name__).warning(
                    "Failed to write ERROR frame to boot-display FIFO: %s", exc
                )
                return

    async def _notify_boot_display_wifi(self, ssid: str, password: str) -> None:
        import errno

        _fifo_path = "/run/gadnet/boot-display.fifo"
        if not os.path.exists(_fifo_path):
            get_module_logger(__name__).warning(
                "boot-display FIFO not found at %s - WIFI credentials not sent",
                _fifo_path,
            )
            return
        message = f"WIFI:{ssid}:{password}\n"
        for _attempt in range(5):
            try:
                fd = os.open(_fifo_path, os.O_WRONLY | os.O_NONBLOCK)
                try:
                    os.write(fd, message.encode("utf-8"))
                finally:
                    os.close(fd)
                get_module_logger(__name__).info(
                    "Sent WIFI credentials to boot-display"
                )
                return
            except OSError as exc:
                if exc.errno == errno.EACCES:
                    get_module_logger(__name__).warning(
                        "boot-display FIFO permission denied - "
                        "check /run/gadnet/ ownership (gadnet group needed)"
                    )
                    return
                if exc.errno == errno.ENXIO and _attempt < 4:
                    await asyncio.sleep(0.1 * (2**_attempt))
                else:
                    get_module_logger(__name__).warning(
                        f"boot-display FIFO WIFI write failed (attempt {_attempt + 1}/5): {exc}"
                    )

    async def _start_setup_listeners(self) -> None:
        try:
            from ..captive_portal.server_manager import start_http_server_for_setup

            http_started = await start_http_server_for_setup()
            try:
                from ...registration.certificate.tls_probe import (
                    start_tls_probe_for_setup,
                )

                if not await start_tls_probe_for_setup():
                    get_module_logger(__name__).warning(
                        "TLS certificate probe did not start with the Setup AP"
                    )
            except Exception as probe_err:
                get_module_logger(__name__).warning(
                    f"TLS certificate probe start failed: {probe_err}"
                )
            if http_started:
                get_module_logger(__name__).info(
                    "   Started HTTP server on port 80 for captive portal"
                )
            else:
                get_module_logger(__name__).error("=" * 60)
                get_module_logger(__name__).error(
                    "CRITICAL: HTTP server on port 80 FAILED TO START"
                )
                get_module_logger(__name__).error("=" * 60)
                get_module_logger(__name__).error(
                    "   Captive portal detection will NOT work!"
                )
                get_module_logger(__name__).error(
                    "   Mobile devices may not auto-detect Setup WiFi"
                )
                get_module_logger(__name__).error("")
                get_module_logger(__name__).error("   TROUBLESHOOTING:")
                get_module_logger(__name__).error(
                    "   1. Check port: ss -tlnp | grep :80"
                )
                get_module_logger(__name__).error(
                    "   2. Check firewall: iptables -L -n | grep 80"
                )
                get_module_logger(__name__).error(
                    "   3. Check logs: /var/log/gadnet/api.log"
                )
                get_module_logger(__name__).error("")
                get_module_logger(__name__).error(
                    "   FALLBACK - Manual navigation required:"
                )
                get_module_logger(__name__).error(
                    f"   https://{self.setup_ip}:8443/captive-portal/portal"
                )
                get_module_logger(__name__).error("=" * 60)
        except Exception as http_error:
            get_module_logger(__name__).error(
                f"Exception starting HTTP server: {http_error}"
            )
            import traceback

            get_module_logger(__name__).error(
                f"HTTP server error traceback: {traceback.format_exc()}"
            )
            get_module_logger(__name__).error(
                f"   FALLBACK: https://{self.setup_ip}:8443/captive-portal/portal"
            )

    async def _monitor_ap_timeout(self) -> None:
        try:
            if not self.ap_info:
                return

            get_module_logger(__name__).info(
                "Starting AP monitor (waiting for admin + WiFi configuration)"
            )

            while True:
                await asyncio.sleep(15)

                if not self.ap_info:
                    get_module_logger(__name__).debug("AP info gone, stopping monitor")
                    break

                if self.ap_info.status in (APStatus.STOPPED, APStatus.STOPPING):
                    get_module_logger(__name__).info(
                        "AP already stopped/stopping, exiting monitor"
                    )
                    break

                admin_done = await self.is_admin_configured()
                if not admin_done:
                    continue

                wifi_done = await self.is_main_wifi_configured()
                if wifi_done:
                    get_module_logger(__name__).info(
                        "Admin and main WiFi configured - stopping Setup AP"
                    )
                    await self.stop_setup_ap(reason="setup_complete")
                    break
                get_module_logger(__name__).debug(
                    "Admin configured but WiFi not yet configured - keeping Setup AP running"
                )

        except asyncio.CancelledError:
            get_module_logger(__name__).debug("AP monitor task cancelled")
        except Exception as e:
            get_module_logger(__name__).error(f"Error in AP monitor: {e}")


setup_ap_manager = SetupAPManager()
