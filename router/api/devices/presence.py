from .manager import device_manager


async def presence_by_mac() -> dict[str, bool]:
    return {
        str(device["mac_address"]).lower(): bool(device.get("is_online"))
        for device in await device_manager.get_all_devices()
        if device.get("mac_address")
    }
