from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
import tempfile
import zoneinfo
from dataclasses import dataclass
from pathlib import Path

TIMEZONE_AREAS = (
    "Africa",
    "America",
    "Antarctica",
    "Arctic",
    "Asia",
    "Atlantic",
    "Australia",
    "Europe",
    "Indian",
    "Pacific",
)
TIMEZONE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+)*")


def timezones() -> list[str]:
    names = {
        name
        for name in zoneinfo.available_timezones()
        if name.split("/", 1)[0] in TIMEZONE_AREAS and "/" in name
    }
    return ["UTC", *sorted(names)]


def timezone_error(value: str) -> str | None:
    if not TIMEZONE_NAME.fullmatch(value or "") or ".." in value:
        return "Choose a time zone from the list, such as Europe/Warsaw."
    known = zoneinfo.available_timezones()
    if known and value not in known:
        return "Choose a time zone from the list, such as Europe/Warsaw."
    return None


EXPORT = re.compile(r"^(\s*(?:export\s+)?)([A-Z][A-Z0-9_]*)=(.*)$")
HIDDEN = {
    "BUILD CONFIGURATION",
    "LBU OVERLAY CONFIGURATION",
    "PATH CONFIGURATION",
    "EVENT SYSTEM CONFIGURATION",
    "EVENT SYSTEM CONFIGURATION (NEW)",
    "TERMINAL OUTPUT COLORS",
    "TERMINAL OUTPUT COLORS - DISABLED FOR CLEAN LOGS",
}
READONLY = {
    "DEFAULT_HOSTNAME",
    "LEGACY_HOSTNAME",
    "EXPECTED_WAN_INTERFACE",
    "REDIS_CONF",
    "REDIS_DATA_DIR",
    "REDIS_LOG_FILE",
    "REDIS_PID_FILE",
    "REDIS_USER",
    "REDIS_GROUP",
    "FIRST_BOOT_CONFIG_UI",
    "FIRST_BOOT_CONFIG_VT",
    "FIRST_BOOT_KMS_WAIT_SEC",
    "FIRST_BOOT_GUI_DETECT_TIMEOUT_SEC",
}


class ConfigError(ValueError):
    pass


@dataclass
class Setting:
    key: str
    value: str
    section: str
    help: str
    index: int
    prefix: str
    readonly: bool = False


class Document:

    def __init__(self, text: str):
        self.text = text
        self.lines = text.splitlines()
        self.settings: dict[str, Setting] = {}
        section = ""
        comments: list[str] = []
        for i, line in enumerate(self.lines):
            if (
                i > 0
                and i + 1 < len(self.lines)
                and re.match(r"^# ={5,}", self.lines[i - 1])
                and re.match(r"^# ={5,}", self.lines[i + 1])
                and line.startswith("# ")
            ):
                section = line[2:].strip()
                comments = []
            match = EXPORT.match(line)
            if match:
                prefix, key, value = match.groups()
                quoted = len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'"
                if quoted:
                    value = value[1:-1]
                readonly = (
                    key in READONLY
                    or section in HIDDEN
                    or any(c in value for c in ("$", "`", "\\", '"', "\n", "\r"))
                    or (not quoted and "#" in value)
                )
                self.settings[key] = Setting(
                    key, value, section, " ".join(comments), i, prefix, readonly
                )
                comments = []
            elif line.startswith("#") and not re.match(r"^# [-=]{5,}", line):
                comments.append(line.lstrip("# "))
            elif not line.strip():
                comments = []

    def values(self) -> dict[str, str]:
        return {key: s.value for key, s in self.settings.items()}

    def render(self, values: dict[str, str]) -> str:
        lines = self.lines.copy()
        for key, value in values.items():
            setting = self.settings.get(key)
            if not setting:
                raise ConfigError(f"Unknown setting: {key}")
            if value == setting.value:
                continue
            if setting.readonly and key != "DEFAULT_HOSTNAME":
                raise ConfigError(f"Read-only setting: {key}")
            if not isinstance(value, str) or any(
                c in value for c in ("$", "`", "\\", '"', "\n", "\r", "\x00")
            ):
                raise ConfigError(f"Unsupported characters: {key}")
            lines[setting.index] = f'{setting.prefix}{key}="{value}"'
        return "\n".join(lines) + "\n"


def validate(values: dict[str, str], document: Document) -> dict[str, str]:
    errors: dict[str, str] = {}
    for key, value in values.items():
        setting = document.settings.get(key)
        if not setting:
            errors[key] = "Unknown setting."
            continue
        if value == setting.value:
            continue
        if setting.readonly:
            errors[key] = "This setting cannot be edited."
        elif not isinstance(value, str) or any(
            c in value for c in ("$", "`", "\\", '"', "\n", "\r", "\x00")
        ):
            errors[key] = "This value contains unsupported characters."
        elif setting.value in ("true", "false") and value not in ("true", "false"):
            errors[key] = "Choose true or false."
        elif re.fullmatch(r"-?\d+", setting.value) and not re.fullmatch(
            r"-?\d+", value
        ):
            errors[key] = "Enter a whole number."
        elif (
            key.endswith("_PORT")
            and value
            and (not value.isdigit() or not 1 <= int(value) <= 65535)
        ):
            errors[key] = "Enter a port from 1 to 65535."

    hostname = values.get("GADNET_HOSTNAME", "")
    if (
        len(hostname) > 253
        or hostname.lower().endswith(".local")
        or not re.fullmatch(
            r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z][a-zA-Z0-9-]{0,62}",
            hostname,
        )
    ):
        errors["GADNET_HOSTNAME"] = (
            "Use a name such as home.lan, without the .local suffix."
        )
    for key in ("WIFI_COUNTRY", "CERT_SUBJECT_COUNTRY"):
        if key in values and not re.fullmatch(r"[A-Z]{2}", values[key]):
            errors[key] = "Enter a two-letter country code, such as PL."
    if values.get("UI_LANGUAGE") not in ("en", "pl"):
        errors["UI_LANGUAGE"] = "Choose English or Polish."
    if "TIMEZONE" in values:
        zone_error = timezone_error(values["TIMEZONE"])
        if zone_error:
            errors["TIMEZONE"] = zone_error
    bounds = {
        "ADMIN_CLIENT_CERT_VALIDITY_DAYS": (30, 825),
        "LBU_COMMIT_TIMEOUT": (1, 3600),
        "STAGE1_RESTART_COUNTDOWN": (0, 3600),
    }
    for key, (low, high) in bounds.items():
        if key in values and (
            not values[key].isdigit() or not low <= int(values[key]) <= high
        ):
            errors[key] = f"Enter a whole number from {low} to {high}."
    for key in ("WAN_INTERFACE", "WLAN_INTERFACE", "BRIDGE_LAN"):
        if values.get(key) and not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", values[key]):
            errors[key] = "Enter a valid network interface name."
    if values.get("WAN_INTERFACE") and values["WAN_INTERFACE"] in (
        values.get("WLAN_INTERFACE"),
        values.get("BRIDGE_LAN"),
    ):
        errors["WAN_INTERFACE"] = (
            "The Internet port must be separate from LAN and Wi-Fi."
        )

    networks = [("ROUTER_SUBNET", "ROUTER_IP", ["LAN", "SETUP_LAN"])]
    for prefix in ("ADMIN", "ISOLATION", "TRUSTED", "IOT", "GUEST"):
        networks.append((prefix + "_SUBNET", prefix + "_GATEWAY", [prefix]))
    if values.get("SETUP_AP_MODE") == "isolated":
        networks.append(("SETUP_AP_SUBNET", "SETUP_AP_IP", ["SETUP_AP"]))
    for subnet_key, gateway_key, pools in networks:
        if subnet_key not in values:
            continue
        try:
            network = ipaddress.IPv4Network(values[subnet_key], strict=True)
            gateway = ipaddress.IPv4Address(values[gateway_key])
            if gateway not in network or gateway in (
                network.network_address,
                network.broadcast_address,
            ):
                errors[gateway_key] = (
                    "The router address must be a host in this subnet."
                )
            for prefix in pools:
                start_key, end_key = prefix + "_DHCP_START", prefix + "_DHCP_END"
                if start_key not in values or end_key not in values:
                    continue
                start, end = ipaddress.IPv4Address(
                    values[start_key]
                ), ipaddress.IPv4Address(values[end_key])
                if (
                    start not in network
                    or end not in network
                    or start > end
                    or start == network.network_address
                    or end == network.broadcast_address
                    or start <= gateway <= end
                ):
                    errors[start_key] = (
                        "The DHCP pool must fit this subnet and exclude the router address."
                    )
        except (ValueError, KeyError):
            errors[subnet_key] = "Enter a valid IPv4 subnet and matching addresses."
    return errors


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ConfigError(f"Refusing a symbolic link: {path}")
    fd, temp = tempfile.mkstemp(prefix=".setup-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode) if hasattr(os, "fchmod") else None
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        if os.name == "posix":
            dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def durable_unlink(path: Path) -> None:
    path.unlink(missing_ok=True)
    if os.name == "posix":
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class ConfigStore:

    def __init__(self, primary: Path, fallback: Path, factory: Path, read_only=False):
        self.paths = (primary, fallback)
        self.read_only = read_only
        self.factory = Document(factory.read_text(encoding="utf-8"))
        self.journal = primary.with_name(".prestage-config-transaction.json")
        if not read_only:
            self.recover()
        elif self.journal.exists():
            raise ConfigError(
                "Recover the pending transaction before opening a preview."
            )
        current = fallback if fallback.exists() else primary
        self.document = Document(current.read_text(encoding="utf-8"))
        self.saved = self.document.values()
        self.fingerprints = self._fingerprints()

    def _fingerprints(self) -> list[str | None]:
        if any(p.is_symlink() for p in self.paths):
            raise ConfigError("Configuration files must not be symbolic links.")
        return [
            hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
            for p in self.paths
        ]

    def recover(self) -> None:
        if not self.journal.exists():
            return
        try:
            transaction = json.loads(self.journal.read_text(encoding="utf-8"))
        except (ValueError, OSError) as exc:
            raise ConfigError("Cannot read the configuration transaction.") from exc
        if not isinstance(transaction, dict):
            raise ConfigError("Invalid configuration transaction.")
        if transaction.get("version") != 1 or transaction.get("state") not in (
            "pending",
            "committed",
        ):
            raise ConfigError(
                "Invalid configuration transaction; recovery is required."
            )
        before = transaction.get("before")
        if not isinstance(before, list) or len(before) != len(self.paths):
            raise ConfigError("Invalid configuration transaction snapshots.")
        for entry in before:
            if entry is not None and (
                not isinstance(entry, dict)
                or not isinstance(entry.get("text"), str)
                or not isinstance(entry.get("mode"), int)
                or not 0 <= entry["mode"] <= 0o777
            ):
                raise ConfigError("Invalid configuration transaction snapshot.")
        if not isinstance(transaction.get("after"), str):
            raise ConfigError("Invalid configuration transaction content.")
        if transaction["state"] == "pending":
            for path, entry in zip(self.paths, transaction["before"], strict=True):
                if entry is None:
                    durable_unlink(path)
                else:
                    atomic_write(path, entry["text"].encode(), entry["mode"])
        else:
            data = transaction["after"].encode()
            if hashlib.sha256(data).hexdigest() != transaction["sha256"]:
                raise ConfigError("Configuration transaction checksum does not match.")
            for path in self.paths:
                atomic_write(
                    path,
                    data,
                    stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o640,
                )
        durable_unlink(self.journal)

    def save(self, values: dict[str, str]) -> None:
        if self.read_only:
            raise ConfigError("A preview cannot save device settings.")
        if self._fingerprints() != self.fingerprints:
            raise ConfigError(
                "Configuration changed outside the editor. Reopen the editor before saving."
            )
        errors = validate(values, self.document)
        if errors:
            raise ConfigError(
                " ".join(f"{key}: {error}" for key, error in errors.items())
            )
        values = values.copy()
        if "DEFAULT_HOSTNAME" in values:
            values["DEFAULT_HOSTNAME"] = values["GADNET_HOSTNAME"]
        content = self.document.render(values)
        before = [
            (
                {
                    "text": p.read_bytes().decode("utf-8"),
                    "mode": stat.S_IMODE(p.stat().st_mode),
                }
                if p.exists()
                else None
            )
            for p in self.paths
        ]
        transaction = {
            "version": 1,
            "state": "pending",
            "before": before,
            "after": content,
            "sha256": hashlib.sha256(content.encode()).hexdigest(),
        }
        if os.name == "posix":
            mounts = []
            for line in Path("/proc/mounts").read_text().splitlines():
                parts = line.split()
                if len(parts) >= 3:
                    mount = parts[1].replace("\\040", " ")
                    if str(self.journal.resolve()).startswith(mount.rstrip("/") + "/"):
                        mounts.append((len(mount), parts[2]))
            if mounts and max(mounts)[1] in ("tmpfs", "ramfs", "overlay"):
                raise ConfigError(
                    "The configuration source is not on a persistent partition."
                )
        atomic_write(self.journal, json.dumps(transaction).encode())
        try:
            for path, entry in zip(self.paths, before, strict=True):
                if entry:
                    atomic_write(
                        path.with_name(path.name + ".prestage.bak"),
                        entry["text"].encode(),
                        entry["mode"],
                    )
                atomic_write(path, content.encode(), entry["mode"] if entry else 0o640)
                if path.read_bytes() != content.encode():
                    raise ConfigError("Configuration read-back verification failed.")
            transaction["state"] = "committed"
            atomic_write(self.journal, json.dumps(transaction).encode())
        except Exception:
            self.recover()
            raise
        durable_unlink(self.journal)
        self.document = Document(content)
        self.saved = self.document.values()
        self.fingerprints = self._fingerprints()
