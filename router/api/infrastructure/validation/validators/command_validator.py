#!/usr/bin/env python3

import asyncio
import re
import subprocess
import unicodedata
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any, ClassVar, cast

from ..core.base import BaseValidator, ValidationResult

SHELL_DANGEROUS_CHARS = [
    ";",
    "&",
    "|",
    ">",
    "<",
    "`",
    "$",
    "(",
    ")",
    "{",
    "}",
    "[",
    "]",
    "\\",
    "'",
    '"',
    "!",
    "\n",
    "\r",
]


class CommandCategory(Enum):

    NETWORK = "network"
    FIREWALL = "firewall"
    SYSTEM = "system"
    SECURITY = "security"
    DEVICE = "device"


class CommandValidator(BaseValidator):

    ALLOWED_COMMANDS: ClassVar[dict] = {
        "ip": {
            "category": CommandCategory.NETWORK,
            "max_args": 20,
            "allowed_subcommands": ["link", "addr", "route", "rule", "neigh"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "rc-service": {
            "category": CommandCategory.SYSTEM,
            "max_args": 15,
            "allowed_subcommands": [
                "start",
                "stop",
                "restart",
                "status",
                "reload",
                "zap",
            ],
            "allowed_services": [
                "dnsmasq",
                "hostapd",
                "chronyd",
                "redis",
                "unbound",
                "gadnet",
                "sshd",
                "networking",
                "wpa_supplicant",
                "bridge-interfaces",
                "syslog",
                "crond",
                "local",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
            "require_service_name": True,
        },
        "hostapd": {
            "category": CommandCategory.NETWORK,
            "max_args": 10,
            "allowed_subcommands": ["-B", "-d", "-K"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "hostapd_cli": {
            "category": CommandCategory.DEVICE,
            "max_args": 5,
            "allowed_subcommands": [
                "-i",
                "-p",
                "all_sta",
                "status",
                "list_networks",
                "get_config",
                "disassociate",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "wpa_supplicant": {
            "category": CommandCategory.NETWORK,
            "max_args": 15,
            "allowed_subcommands": ["-B", "-i", "-c", "-D", "-P"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "iw": {
            "category": CommandCategory.NETWORK,
            "max_args": 20,
            "allowed_subcommands": [
                "dev",
                "phy",
                "list",
                "scan",
                "connect",
                "disconnect",
                "set",
                "event",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "arping": {
            "category": CommandCategory.NETWORK,
            "max_args": 10,
            "allowed_subcommands": ["-U", "-A", "-D", "-c", "-I", "-w", "-s"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "nbtscan": {
            "category": CommandCategory.DEVICE,
            "max_args": 5,
            "allowed_subcommands": ["-q", "-s", "-t"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "nmap": {
            "category": CommandCategory.SECURITY,
            "max_args": 15,
            "allowed_subcommands": [
                "-sn",
                "-O",
                "-p",
                "-sT",
                "-sU",
                "-sV",
                "-T3",
                "-T4",
                "--top-ports",
                "-oX",
                "--no-stylesheet",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "tc": {
            "category": CommandCategory.NETWORK,
            "max_args": 20,
            "allowed_subcommands": [
                "qdisc",
                "class",
                "filter",
                "show",
                "add",
                "del",
                "change",
                "replace",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "kill": {
            "category": CommandCategory.SYSTEM,
            "max_args": 3,
            "allowed_subcommands": [
                "-HUP",
                "-TERM",
                "-KILL",
                "-USR1",
                "-USR2",
                "-SIGHUP",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "killall": {
            "category": CommandCategory.SYSTEM,
            "max_args": 5,
            "allowed_subcommands": [
                "-HUP",
                "-TERM",
                "-KILL",
                "-USR1",
                "-USR2",
                "-SIGHUP",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "dnsmasq": {
            "category": CommandCategory.NETWORK,
            "max_args": 15,
            "allowed_subcommands": ["-C", "-d", "-k", "-q", "-x", "--test", "-h", "-v"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "unbound": {
            "category": CommandCategory.NETWORK,
            "max_args": 10,
            "allowed_subcommands": ["-c", "-d", "-v", "-h"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "unbound-control": {
            "category": CommandCategory.NETWORK,
            "max_args": 15,
            "allowed_subcommands": [
                "status",
                "stats",
                "stats_noreset",
                "reload",
                "flush_cache",
                "flush_zone",
                "flush",
                "flush_negative",
                "flush_bogus",
                "lookup",
                "dump_cache",
                "log_reopen",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "conntrack": {
            "category": CommandCategory.NETWORK,
            "max_args": 12,
            "allowed_subcommands": [
                "-D",
                "-L",
                "-s",
                "-d",
                "-p",
                "--dport",
                "-f",
                "-o",
                "extended",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "unbound-checkconf": {
            "category": CommandCategory.NETWORK,
            "max_args": 5,
            "allowed_subcommands": [],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "unbound-anchor": {
            "category": CommandCategory.NETWORK,
            "max_args": 10,
            "allowed_subcommands": ["-a", "-v", "-f", "-r", "-c"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "modprobe": {
            "category": CommandCategory.SYSTEM,
            "max_args": 10,
            "allowed_subcommands": [
                "-r",
                "-v",
                "-n",
                "-q",
                "bridge",
                "8021q",
                "nf_conntrack",
                "nf_conntrack_ipv4",
                "nf_nat",
                "xt_conntrack",
                "br_netfilter",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "sysctl": {
            "category": CommandCategory.SYSTEM,
            "max_args": 10,
            "allowed_subcommands": ["-w", "-p", "-a", "-n", "-e"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "cp": {
            "category": CommandCategory.SYSTEM,
            "max_args": 10,
            "allowed_subcommands": ["-f", "-p", "-r", "-a"],
            "accepts_file_arg": True,
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "mv": {
            "category": CommandCategory.SYSTEM,
            "max_args": 10,
            "allowed_subcommands": ["-f"],
            "accepts_file_arg": True,
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "mkdir": {
            "category": CommandCategory.SYSTEM,
            "max_args": 10,
            "allowed_subcommands": ["-p", "-m"],
            "accepts_file_arg": True,
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "tee": {
            "category": CommandCategory.SYSTEM,
            "max_args": 5,
            "allowed_subcommands": ["-a"],
            "accepts_file_arg": True,
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "chown": {
            "category": CommandCategory.SYSTEM,
            "max_args": 10,
            "allowed_subcommands": ["-R"],
            "accepts_file_arg": True,
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "chmod": {
            "category": CommandCategory.SYSTEM,
            "max_args": 10,
            "allowed_subcommands": ["-R"],
            "accepts_file_arg": True,
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "dhcp_release": {
            "category": CommandCategory.NETWORK,
            "max_args": 3,
            "allowed_subcommands": ["br-lan"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "cat": {
            "category": CommandCategory.SYSTEM,
            "max_args": 3,
            "allowed_subcommands": [],
            "accepts_file_arg": True,
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "rm": {
            "category": CommandCategory.SYSTEM,
            "max_args": 10,
            "allowed_subcommands": ["-f", "-r", "-rf"],
            "accepts_file_arg": True,
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "sed": {
            "category": CommandCategory.SYSTEM,
            "max_args": 10,
            "allowed_subcommands": ["-i", "-e", "-n"],
            "accepts_file_arg": True,
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$"],
        },
        "ifconfig": {
            "category": CommandCategory.NETWORK,
            "max_args": 10,
            "allowed_subcommands": ["up", "down"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "brctl": {
            "category": CommandCategory.NETWORK,
            "max_args": 10,
            "allowed_subcommands": [
                "addbr",
                "delbr",
                "addif",
                "delif",
                "show",
                "stp",
                "showmacs",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "vconfig": {
            "category": CommandCategory.NETWORK,
            "max_args": 10,
            "allowed_subcommands": ["add", "rem", "set_flag"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "ethtool": {
            "category": CommandCategory.NETWORK,
            "max_args": 10,
            "allowed_subcommands": ["-i", "-S", "-g", "-k", "-K"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "rfkill": {
            "category": CommandCategory.NETWORK,
            "max_args": 5,
            "allowed_subcommands": ["list", "block", "unblock"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "wpa_cli": {
            "category": CommandCategory.NETWORK,
            "max_args": 10,
            "allowed_subcommands": [
                "-i",
                "status",
                "scan",
                "scan_results",
                "list_networks",
                "disconnect",
                "reconnect",
                "terminate",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "rc-update": {
            "category": CommandCategory.SYSTEM,
            "max_args": 5,
            "allowed_subcommands": ["add", "del", "show"],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
        "pkill": {
            "category": CommandCategory.SYSTEM,
            "max_args": 5,
            "allowed_subcommands": [
                "-f",
                "-HUP",
                "-TERM",
                "-KILL",
                "-USR1",
                "-USR2",
                "-SIGHUP",
            ],
            "dangerous_patterns": [";", "&", "|", ">", "<", "`", "$", "\\"],
        },
    }

    def __init__(self) -> None:
        super().__init__()

    def _normalize_command_name(self, command: str) -> str:
        import os

        if os.path.sep in command or "/" in command:
            basename = Path(command).name
            self.logger.debug(f"Normalized command path: '{command}' -> '{basename}'")
            return basename

        return command

    def _normalize_unicode(self, text: str) -> str:
        if not text:
            return text

        normalized = unicodedata.normalize("NFKC", text)

        normalized = "".join(
            c for c in normalized if unicodedata.category(c) not in ("Cf", "Cc")
        )

        for char in normalized:
            if ord(char) > 127:
                self.logger.warning(
                    f"Non-ASCII character detected in command: U+{ord(char):04X} '{char}'"
                )

        return normalized

    def validate_command(
        self,
        cmd: list[str],
        category: CommandCategory | None = None,
    ) -> ValidationResult:
        result = self.create_result()

        if not cmd or not isinstance(cmd, list):
            result.add_error("Command must be a non-empty list")
            return result

        command_raw = cmd[0]
        args = cmd[1:]

        command = self._normalize_command_name(command_raw)
        if command == "doas" and args:
            command_raw = args[0]
            args = args[1:]
            command = self._normalize_command_name(command_raw)

        if command == "nft":
            result.add_error(
                "Command 'nft' is not allowed here: use api.network.netfilter.nft "
                "(gadnet-priv.sh nft_apply / nft_list)"
            )
            return result

        if command not in self.ALLOWED_COMMANDS:
            if command_raw != command:
                result.add_error(
                    f"Command '{command}' (from path '{command_raw}') is not allowed"
                )
            else:
                result.add_error(f"Command '{command}' is not allowed")
            return result

        command_config = self.ALLOWED_COMMANDS[command]

        if category and command_config["category"] != category:
            result.add_error(
                f"Command '{command}' not allowed for category {category.value}"
            )
            return result

        if len(args) > command_config["max_args"]:
            result.add_error(
                f"Too many arguments for '{command}' (max {command_config['max_args']})"
            )
            return result

        full_command = self._normalize_unicode(" ".join(cmd))

        for char in full_command:
            if ord(char) > 127:
                result.add_error(
                    f"Non-ASCII character detected in command "
                    f"(U+{ord(char):04X}) - potential homoglyph attack"
                )
                return result

        for pattern in command_config["dangerous_patterns"]:
            if pattern in full_command:
                result.add_error(f"Dangerous pattern '{pattern}' found in command")
                return result

        if "allowed_subcommands" in command_config and args:
            if command_config.get("require_service_name", False):
                if len(args) < 2:
                    result.add_error(
                        f"'{command}' requires at least 2 arguments: <service> <action>"
                    )
                    return result

                service_name = args[0]
                action = args[1]

                if (
                    "allowed_services" in command_config
                    and service_name not in command_config["allowed_services"]
                ):
                    result.add_error(
                        f"Service '{service_name}' not allowed for '{command}'"
                    )
                    return result

                if action not in command_config["allowed_subcommands"]:
                    result.add_error(f"Action '{action}' not allowed for '{command}'")
                    return result
            else:
                first_arg = args[0]
                if command == "ip" and first_arg in ("-4", "-6"):
                    if len(args) < 2:
                        result.add_error(
                            f"'{command} {first_arg}' requires a subcommand"
                        )
                        return result
                    first_arg = args[1]
                if command_config.get("accepts_file_arg") and first_arg.startswith("/"):
                    allowed_dirs = [
                        "/tmp/",
                        "/var/lib/gadnet/",
                        "/var/lib/misc/",
                        "/var/run/",
                        "/etc/gadnet/",
                        "/etc/hostapd/",
                        "/etc/dhcp/",
                    ]
                    if not any(first_arg.startswith(d) for d in allowed_dirs):
                        result.add_error(
                            f"File path '{first_arg}' not in allowed directories"
                        )
                        return result
                elif first_arg not in command_config["allowed_subcommands"]:
                    result.add_error(
                        f"Subcommand '{first_arg}' not allowed for '{command}'"
                    )
                    return result

        self._validate_command_security(cmd, result)

        result.data["validated_command"] = cmd
        result.data["category"] = command_config["category"].value

        return result

    def _validate_command_security(
        self, cmd: list[str], result: ValidationResult
    ) -> None:
        full_command = " ".join(cmd)

        injection_patterns = [
            r".*[;&|`].*",
            r".*\$\(.*\).*",
            r".*\`.*\`.*",
            r".*<\(.*\).*",
            r".*>\(.*\).*",
        ]

        for pattern in injection_patterns:
            if re.match(pattern, full_command):
                result.add_error(f"Command injection pattern detected: {pattern}")

        if ".." in full_command or "/proc/" in full_command or "/sys/" in full_command:
            result.add_warning("Potential path traversal detected")

        suspicious_paths = ["/etc/passwd", "/etc/shadow", "/root/", "~/.ssh/"]
        for path in suspicious_paths:
            if path in full_command:
                result.add_error(f"Access to sensitive path detected: {path}")

    async def execute_validated_command(
        self,
        cmd: list[str],
        category: CommandCategory | None = None,
        ignore_errors: bool = False,
        timeout: int = 30,
        admin_username: str | None = None,
    ) -> tuple[int, str, str]:
        try:
            validation_result = self.validate_command(cmd, category)
            if not validation_result.is_valid:
                error_msg = f"Command validation failed: {validation_result.errors}"
                self.logger.error(error_msg)
                return -1, "", error_msg

            await self._log_command_execution(cmd, admin_username)

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                limit=1024 * 1024,
                env=self._get_safe_environment(),
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(), timeout=timeout
                )
            except TimeoutError:
                process.kill()
                await process.wait()
                error_msg = f"Command timed out after {timeout} seconds"
                self.logger.error(f"Command timeout: {' '.join(cmd)}")
                return -1, "", error_msg

            return_code = cast("int", process.returncode)
            stdout_str = stdout.decode("utf-8", errors="ignore")
            stderr_str = stderr.decode("utf-8", errors="ignore")

            self.logger.info(
                f"Command executed: {' '.join(cmd)} -> exit code: {return_code}"
            )

            if return_code != 0 and not ignore_errors:
                self.logger.warning(f"Command failed: {' '.join(cmd)} -> {stderr_str}")

            return return_code, stdout_str, stderr_str

        except Exception as e:
            error_msg = f"Command execution error: {e}"
            self.logger.error(f"Failed to execute command {' '.join(cmd)}: {e}")
            return -1, "", error_msg

    def _get_safe_environment(self) -> dict[str, str]:
        import os

        safe_env = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }

        preserve_vars = ["HOME", "USER", "LOGNAME"]
        for var in preserve_vars:
            if var in os.environ:
                safe_env[var] = os.environ[var]

        return safe_env

    async def _log_command_execution(
        self,
        cmd: list[str],
        admin_username: str | None = None,
    ) -> None:
        try:
            from ....core.database import db

            log_entry = {
                "command": " ".join(cmd),
                "admin_username": admin_username,
                "timestamp": datetime.now(UTC).isoformat(),
                "source": "unified_command_validator",
            }

            log_key = f"command_log:{int(datetime.now(UTC).timestamp())}"
            await db.set(log_key, log_entry, expire=86400 * 30)

        except Exception as e:
            self.logger.error(f"Failed to log command execution: {e}")

    def validate(self, data: Any) -> ValidationResult:
        if isinstance(data, list):
            return self.validate_command(data)
        if isinstance(data, dict) and "command" in data:
            cmd = data["command"]
            category = data.get("category")
            if category and isinstance(category, str):
                try:
                    category = CommandCategory(category)
                except ValueError:
                    category = None
            return self.validate_command(cmd, category)
        return self.create_result(False, ["Invalid command data format"])


unified_command_validator = CommandValidator()


async def execute_validated_command(
    cmd: list[str],
    category: CommandCategory | None = None,
    ignore_errors: bool = False,
    timeout: int = 30,
    admin_username: str | None = None,
) -> tuple[int, str, str]:
    return await unified_command_validator.execute_validated_command(
        cmd, category, ignore_errors, timeout, admin_username
    )
