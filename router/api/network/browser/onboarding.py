from __future__ import annotations

from typing import Literal

WINDOWS_PROBE_HOST = "www.msftconnecttest.com"
WINDOWS_PROBE_HOSTS = (WINDOWS_PROBE_HOST, "ipv6.msftconnecttest.com")
ANDROID_PROBE_HOSTS = ("connectivitycheck.gstatic.com", "connectivitycheck.android.com")
WINDOWS_PROBE_SET_V4 = "G_WINPROBE_V4"
WINDOWS_PROBE_SET_V6 = "G_WINPROBE_V6"
BROWSER_ONLY_MAC_SET = "G_BONLY_MACS"


def onboarding_probe_hosts(domains: list[str]) -> list[str]:
    hosts = (
        list(WINDOWS_PROBE_HOSTS)
        if any(h in domains for h in WINDOWS_PROBE_HOSTS)
        else []
    )
    return hosts + [host for host in ANDROID_PROBE_HOSTS if host in domains]


async def browser_onboarding_state(
    ip: str | None,
) -> Literal["paired", "onboarding"] | None:
    from ...browser import store
    from ...browser.posture import device_mac_for_ip
    from ...devices.ownership import device_ownership_manager
    from ...onboarding.hosting import download_refused_for
    from .mode_manager import get_browser_only_manager

    manager = get_browser_only_manager()
    if manager is None or download_refused_for(ip):
        return None
    flagged = manager.enforced_macs()
    if not flagged:
        return None
    mac = await device_mac_for_ip(store.normalise_client_ip(ip))
    if not mac or mac not in flagged:
        return None
    owner, _ = await device_ownership_manager.get_device_owner(mac)
    if not owner:
        return None
    if await store.has_paired_device(owner, mac):
        return "paired"
    return "onboarding"


windows_onboarding_state = browser_onboarding_state
