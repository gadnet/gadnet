from ipaddress import AddressValueError, IPv4Address
from pathlib import Path
from stat import S_ISLNK, S_ISREG
from typing import NamedTuple

_DNSMASQ_FRAGMENTS = Path("/etc/dnsmasq.d")
_LEGACY_HOSTS_FILE = Path("/etc/dhcp-hosts")


class SavedDHCPConfig(NamedTuple):
    contents: str
    range_sources_read: bool
    addresses: set[int]
    reservation_sources_read: bool


def _record_addresses(value: str) -> set[int]:
    addresses = set()
    for field in value.split(","):
        try:
            addresses.add(int(IPv4Address(field.strip())))
        except AddressValueError:
            continue
    return addresses


def _read_directory(path: Path, pattern: str) -> tuple[list[str], bool]:
    contents: list[str] = []
    readable = True
    try:
        if path.is_symlink():
            return [], False
        for item in sorted(path.iterdir()):
            if (
                not item.match(pattern)
                or item.name.startswith((".", "#"))
                or item.name.endswith(("~", "#"))
            ):
                continue
            mode = item.lstat().st_mode
            if S_ISLNK(mode):
                readable = False
            elif S_ISREG(mode):
                contents.append(item.read_text(encoding="utf-8"))
    except (OSError, UnicodeError):
        return contents, False
    return contents, readable


def _host_file_addresses(content: str) -> set[int]:
    return {
        address
        for line in content.splitlines()
        for address in _record_addresses(line.partition("#")[0])
    }


def read_saved_dhcp_config(
    base: str, zone_dir: Path, hosts_dir: Path | None
) -> SavedDHCPConfig:
    addresses: set[int] = set()
    range_sources_read = True
    reservation_sources_read = hosts_dir is not None
    pending = [base]
    configs: list[str] = []
    config_dirs: set[Path] = set()
    hosts_seen = False
    legacy_seen = False
    while pending:
        config = pending.pop()
        configs.append(config)
        for line in config.splitlines():
            directive, _, value = line.partition("#")[0].partition("=")
            name, value = directive.strip(), value.strip()
            if name == "conf-dir":
                raw_path, _, selector = value.partition(",")
                path = Path(raw_path)
                if path in {_DNSMASQ_FRAGMENTS, zone_dir} and selector == "*.conf":
                    if path not in config_dirs:
                        config_dirs.add(path)
                        contents, readable = _read_directory(path, "*.conf")
                        range_sources_read &= readable
                        pending.extend(contents)
                else:
                    range_sources_read = False
            elif name in {"conf-file", "conf-script"}:
                range_sources_read = False
            elif hosts_dir is None:
                continue
            elif name == "dhcp-host":
                addresses.update(_record_addresses(value))
            elif name == "dhcp-hostsdir" and value == str(hosts_dir):
                if not hosts_seen:
                    hosts_seen = True
                    contents, readable = _read_directory(hosts_dir, "*")
                    reservation_sources_read &= readable
                    for content in contents:
                        addresses.update(_host_file_addresses(content))
            elif name == "dhcp-hostsfile" and value == str(_LEGACY_HOSTS_FILE):
                if not legacy_seen:
                    legacy_seen = True
                    try:
                        if _LEGACY_HOSTS_FILE.is_symlink():
                            reservation_sources_read = False
                            continue
                        legacy = _LEGACY_HOSTS_FILE.read_text(encoding="utf-8")
                    except (OSError, UnicodeError):
                        reservation_sources_read = False
                    else:
                        addresses.update(_host_file_addresses(legacy))
            elif name in {"dhcp-hostsdir", "dhcp-hostsfile", "read-ethers"}:
                reservation_sources_read = False
    return SavedDHCPConfig(
        "\n".join(configs),
        range_sources_read,
        addresses,
        range_sources_read and reservation_sources_read,
    )
