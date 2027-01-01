#!/usr/bin/env python3

import subprocess
import time

from pydantic import BaseModel

from ...core.exceptions import (
    DeviceError,
    NetworkError,
    SecurityError,
    SystemOperationError,
    ValidationError,
)
from ...infrastructure.logging.logger_factory import get_module_logger

from ...infrastructure.validation.validators import (
    CommandValidator as StaticCommandValidator,
)
from .privileged import WRAPPED_COMMANDS, priv_command_argv

_COMMAND_FAILURES: dict[str, type[Exception]] = {
    "device": DeviceError,
    "network": NetworkError,
    "firewall": NetworkError,
    "system": SystemOperationError,
    "security": SecurityError,
}


class CommandExecutionResult(BaseModel):

    return_code: int
    stdout: str
    stderr: str
    command_type: str
    execution_time_ms: float | None = None
    safe_command: str


_STATION_DUMP = ["station", "dump"]


class CommandExecutor:

    COMMAND_PATHS = {
        "ip": "/sbin/ip",
        "tc": "/sbin/tc",
        "ifconfig": "/sbin/ifconfig",
        "brctl": "/usr/sbin/brctl",
        "vconfig": "/usr/sbin/vconfig",
        "ethtool": "/usr/sbin/ethtool",
        "iw": "/usr/sbin/iw",
        "rfkill": "/usr/sbin/rfkill",
        "wpa_cli": "/usr/sbin/wpa_cli",
        "wpa_supplicant": "/usr/sbin/wpa_supplicant",
        "hostapd": "/usr/sbin/hostapd",
        "hostapd_cli": "/usr/bin/hostapd_cli",
        "dnsmasq": "/usr/sbin/dnsmasq",
        "rc-service": "/sbin/rc-service",
        "rc-update": "/sbin/rc-update",
        "modprobe": "/sbin/modprobe",
        "sysctl": "/sbin/sysctl",
        "kill": "/bin/kill",
        "killall": "/usr/bin/killall",
        "pkill": "/usr/bin/pkill",
        "mkdir": "/bin/mkdir",
        "cp": "/bin/cp",
        "mv": "/bin/mv",
        "tee": "/usr/bin/tee",
        "chown": "/bin/chown",
        "chmod": "/bin/chmod",
        "rm": "/bin/rm",
        "sed": "/bin/sed",
        "cat": "/bin/cat",
        "dhcp_release": "/usr/bin/dhcp_release",
        "nmap": "/usr/bin/nmap",
        "arping": "/usr/sbin/arping",
        "nbtscan": "/usr/bin/nbtscan",
        "unbound": "/usr/sbin/unbound",
        "unbound-control": "/usr/sbin/unbound-control",
        "unbound-checkconf": "/usr/sbin/unbound-checkconf",
        "unbound-anchor": "/usr/sbin/unbound-anchor",
        "conntrack": "/usr/sbin/conntrack",
    }

    @classmethod
    async def execute_validated_command(
        cls,
        cmd: list[str],
        command_type: str = "system",
        ignore_errors: bool = False,
        timeout_seconds: int | None = 30,
        custom_exception: type[Exception] | None = None,
    ) -> CommandExecutionResult:
        from .subprocess_manager import run_command_with_timeout

        started = time.monotonic()
        logger = get_module_logger(__name__)
        argv, safe_cmd = cls._resolve_command(cmd, command_type)
        logger.debug("Executing validated %s command: %s", command_type, safe_cmd)
        failure = custom_exception or _COMMAND_FAILURES.get(command_type, NetworkError)

        try:
            return_code, stdout, stderr = await run_command_with_timeout(
                argv, timeout=timeout_seconds, quiet_timeout=ignore_errors
            )
        except TimeoutError:
            message = f"{command_type.title()} command timed out after {timeout_seconds}s: {safe_cmd}"
            if not ignore_errors:
                raise failure(message) from None
            logger.debug(message)
            return_code, stdout, stderr = 124, b"", b"Command timed out"
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            message = (
                f"{command_type.title()} command execution error: {safe_cmd} "
                f"({type(error).__name__})"
            )
            if not ignore_errors:
                raise failure(message) from None
            logger.debug(message)
            return_code, stdout, stderr = 1, b"", str(error).encode(errors="replace")

        stdout_text = stdout.decode(errors="replace") if stdout else ""
        stderr_text = stderr.decode(errors="replace") if stderr else ""
        if return_code and not ignore_errors:
            message = f"{command_type.title()} command failed (exit {return_code}): {safe_cmd}"
            if stderr_text and (
                "Operation not permitted" in stderr_text
                or "Permission denied" in stderr_text
            ):
                message += " (permission denied)"
            raise failure(message)

        execution_ms = (time.monotonic() - started) * 1000
        logger.debug(
            "%s command completed (exit %s, %.1fms): %s",
            command_type,
            return_code,
            execution_ms,
            safe_cmd,
        )
        return CommandExecutionResult(
            return_code=return_code,
            stdout=stdout_text,
            stderr=stderr_text,
            command_type=command_type,
            execution_time_ms=execution_ms,
            safe_command=safe_cmd,
        )

    @classmethod
    def _resolve_command(
        cls, cmd: list[str], command_type: str
    ) -> tuple[list[str], str]:
        if (
            not isinstance(cmd, list)
            or not cmd
            or not all(isinstance(arg, str) for arg in cmd)
        ):
            raise ValidationError(
                f"{command_type.title()} command validation failed: invalid argv"
            )
        if not StaticCommandValidator().validate_command(cmd).is_valid:
            raise ValidationError(f"{command_type.title()} command validation failed")

        explicit_doas = cmd[0].rsplit("/", 1)[-1] == "doas"
        command, *arguments = cmd[1:] if explicit_doas else cmd
        name = command.rsplit("/", 1)[-1]
        path = cls.COMMAND_PATHS.get(name)
        if path is None:
            if explicit_doas:
                raise ValidationError("Privileged command has no vetted executable")
            return cmd, name
        if command not in (name, path):
            raise ValidationError(f"{name} command does not match vetted path {path}")
        if name in WRAPPED_COMMANDS:
            return priv_command_argv(name, *arguments), name
        if name == "iw" and arguments[:1] == ["dev"] and arguments[2:] == _STATION_DUMP:
            return [path, *arguments], name
        return ["doas", path, *arguments], name


async def execute_validated_device_command(
    cmd: list[str], ignore_errors: bool = False
) -> tuple[int, str, str]:
    result = await CommandExecutor.execute_validated_command(
        cmd=cmd, command_type="device", ignore_errors=ignore_errors
    )
    return result.return_code, result.stdout, result.stderr


async def execute_validated_network_command(
    cmd: list[str], ignore_errors: bool = False
) -> tuple[int, str, str]:
    result = await CommandExecutor.execute_validated_command(
        cmd=cmd, command_type="network", ignore_errors=ignore_errors
    )
    return result.return_code, result.stdout, result.stderr
