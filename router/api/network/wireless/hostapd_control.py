from typing import Literal

from ...infrastructure.system.command_executor import CommandExecutor


async def read_hostapd(
    interface: str, operation: Literal["get_config", "all_sta", "status"]
) -> str | None:
    result = await CommandExecutor.execute_validated_command(
        cmd=["hostapd_cli", "-i", interface, operation],
        command_type="device",
        ignore_errors=True,
        timeout_seconds=1.5,
    )
    if result.return_code == 0 and not result.stderr.strip():
        return result.stdout
    return None
