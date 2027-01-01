from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Literal

from api.i18n import N_

logger = logging.getLogger(__name__)

AlertGroup = Literal["account", "devices", "threats", "household", "system"]
AlertSeverity = Literal["low", "medium", "high", "critical"]
AlertLevel = Literal["off", "info", "alert"]
ALERT_LEVELS: tuple[AlertLevel, ...] = ("off", "info", "alert")

SETTING_PREFIX = "ADMIN_ALERT_"
_TOGGLE_CACHE_SECONDS = 15.0


@dataclass(frozen=True)
class AdminAlert:

    id: str
    group: AlertGroup
    label: str
    description: str
    severity: AlertSeverity
    default_enabled: bool = True
    locked: bool = False

    @property
    def setting_key(self) -> str:
        return f"{SETTING_PREFIX}{self.id.upper()}"

    @property
    def default_level(self) -> AlertLevel:
        if not self.default_enabled:
            return "off"
        return "alert" if self.severity in ("high", "critical") else "info"


GROUP_LABELS: dict[AlertGroup, str] = {
    "account": N_("Admin account"),
    "devices": N_("Devices"),
    "threats": N_("Threats and attacks"),
    "household": N_("Household and GADNET Browser"),
    "system": N_("System and updates"),
}

ALERTS: tuple[AdminAlert, ...] = (
    AdminAlert(
        "admin_login",
        "account",
        N_("Admin sign-in"),
        N_(
            "Someone signed in to an admin account (passkey or certificate "
            "and PIN), with the address and whether it was a new one."
        ),
        "medium",
    ),
    AdminAlert(
        "ssh_login",
        "account",
        N_("SSH sign-in"),
        N_(
            "Someone opened an SSH session on the router with an admin key "
            "or a temporary session file, with the account and address."
        ),
        "medium",
    ),
    AdminAlert(
        "ssh_access_changed",
        "account",
        N_("SSH access changed"),
        N_(
            "SSH access was turned on or off, a key was added or deleted, a "
            "temporary session was prepared or revoked, or the admin "
            "account's doas password changed."
        ),
        "high",
    ),
    AdminAlert(
        "admin_auth_failure",
        "account",
        N_("Failed admin sign-in"),
        N_(
            "A wrong PIN for the admin certificate, including guessing from "
            "an address the certificate is not bound to. Repeated refused "
            "passkeys are reported as repeated failed sign-ins."
        ),
        "high",
    ),
    AdminAlert(
        "account_lockout",
        "account",
        N_("Repeated failed sign-ins"),
        N_(
            "Repeated failed sign-ins from one address within a day: refused "
            "passkeys or certificates, or a replayed session token."
        ),
        "high",
    ),
    AdminAlert(
        "emergency_recovery",
        "account",
        N_("Emergency recovery"),
        N_(
            "The recovery phrase was used, or recovery was refused after too "
            "many attempts. Always sent: it is how you learn that someone "
            "else took over the admin account."
        ),
        "critical",
        locked=True,
    ),
    AdminAlert(
        "admin_passkey_added",
        "account",
        N_("Admin passkey added on a device"),
        N_(
            "A device setup code from the Credentials page was used to create "
            "an administrator passkey on one of your devices."
        ),
        "high",
    ),
    AdminAlert(
        "admin_rate_limit",
        "account",
        N_("Admin over a rate limit"),
        N_(
            "An admin session exceeded a request limit and was let through "
            "by the admin exemption. Usually many open tabs."
        ),
        "low",
        default_enabled=False,
    ),
    AdminAlert(
        "credential_expiring",
        "account",
        N_("Passkey or certificate expiring"),
        N_("An admin passkey or a router certificate is close to expiry."),
        "medium",
    ),
    AdminAlert(
        "new_device",
        "devices",
        N_("New device waiting for approval"),
        N_(
            "A device joined the network for the first time and waits in "
            "isolation until you approve it."
        ),
        "medium",
    ),
    AdminAlert(
        "device_auto_isolated",
        "devices",
        N_("Device isolated automatically"),
        N_(
            "A device was moved to isolation because it matched the "
            "fingerprint of an isolated device."
        ),
        "medium",
    ),
    AdminAlert(
        "device_blocked",
        "devices",
        N_("Device blocked"),
        N_("An admin blocked a device. Useful when several people administer."),
        "low",
        default_enabled=False,
    ),
    AdminAlert(
        "device_zone_changed",
        "devices",
        N_("Device approved or moved to a zone"),
        N_("An admin approved a device or moved it to another zone."),
        "low",
        default_enabled=False,
    ),
    AdminAlert(
        "admin_ip_conflict",
        "devices",
        N_("Admin address conflict"),
        N_(
            "Another device answers on the address reserved for the admin "
            "phone and the router could not resolve it."
        ),
        "high",
    ),
    AdminAlert(
        "dhcp_address_conflict",
        "devices",
        N_("Address conflict"),
        N_(
            "A device refused the address the router offered because another "
            "device already uses it (DHCPDECLINE)."
        ),
        "medium",
    ),
    AdminAlert(
        "ips_threat",
        "threats",
        N_("Threat detected"),
        N_(
            "Behaviour detection found a threat on a device (including one "
            "the router did not block)."
        ),
        "high",
    ),
    AdminAlert(
        "admin_access_dropped",
        "threats",
        N_("Repeated connections blocked at the admin listener"),
        N_(
            "The firewall blocked several separate connection attempts to the admin listener."
        ),
        "medium",
    ),
    AdminAlert(
        "ml_new_destination_session",
        "threats",
        N_("Long session to a new network"),
        N_(
            "A device kept one quiet connection open for a long time to a "
            "network it had never used, the shape of a remote shell. Only "
            "reported, never blocked; push channels can look the same."
        ),
        "medium",
    ),
    AdminAlert(
        "ips_isolated",
        "threats",
        N_("Device isolated by threat protection"),
        N_("Threat protection cut a device off the network."),
        "high",
    ),
    AdminAlert(
        "ips_released",
        "threats",
        N_("Device released from threat isolation"),
        N_("A device isolated by threat protection got its access back."),
        "low",
    ),
    AdminAlert(
        "tls_fingerprint",
        "threats",
        N_("Known malicious TLS client"),
        N_("A device's TLS fingerprint matched a threat-intelligence list."),
        "high",
    ),
    AdminAlert(
        "dns_c2_beacon",
        "threats",
        N_("Command-and-control beacon"),
        N_(
            "A device looks up a domain at a regular rhythm typical of "
            "malware calling home."
        ),
        "high",
    ),
    AdminAlert(
        "dns_idn_homograph",
        "threats",
        N_("Look-alike domain"),
        N_(
            "A device looked up a domain that imitates another with "
            "look-alike letters. Often phishing, sometimes a false alarm."
        ),
        "medium",
        default_enabled=False,
    ),
    AdminAlert(
        "arp_spoofing",
        "threats",
        N_("ARP spoofing"),
        N_(
            "A device claims another device's address on the local network, "
            "the usual first step of intercepting traffic."
        ),
        "high",
    ),
    AdminAlert(
        "ip_spoof",
        "threats",
        N_("Address not leased by the router"),
        N_(
            "A device sends from an address the router did not lease to it, "
            "or from another device's address."
        ),
        "high",
    ),
    AdminAlert(
        "threat_ip_hit",
        "threats",
        N_("Connection to a known malicious address"),
        N_(
            "A device tried to reach an address on a threat-intelligence "
            "blocklist (botnet control servers, hijacked networks). The router "
            "dropped it; the device may be infected."
        ),
        "high",
    ),
    AdminAlert(
        "wifi_attack",
        "threats",
        N_("Wi-Fi attack"),
        N_(
            "Repeated failed Wi-Fi authentication, clients that never finish "
            "the handshake, or a copied device address."
        ),
        "high",
    ),
    AdminAlert(
        "wifi_config_changed",
        "threats",
        N_("Wi-Fi settings changed"),
        N_("The Wi-Fi network name, password or security changed."),
        "medium",
    ),
    AdminAlert(
        "fraud_alert",
        "threats",
        N_("Push Protection rule"),
        N_(
            "A Push Protection rule matched. Switched off, the device that "
            "triggered it is still told; the admins are not."
        ),
        "high",
    ),
    AdminAlert(
        "security_level",
        "threats",
        N_("Raised threat level"),
        N_("The router's overall security monitor raised the threat level."),
        "high",
    ),
    AdminAlert(
        "guardian_unlock_request",
        "household",
        N_("Request to unblock a page"),
        N_("A household member asks a guardian to open a blocked domain."),
        "medium",
    ),
    AdminAlert(
        "browser_paired",
        "household",
        N_("New GADNET Browser signed in"),
        N_(
            "A GADNET Browser was paired with someone's account. The person "
            "is told either way."
        ),
        "medium",
    ),
    AdminAlert(
        "browser_silent",
        "household",
        N_("GADNET Browser went silent"),
        N_(
            "A household member's GADNET Browser stopped reporting while "
            "their device is still on the network."
        ),
        "medium",
    ),
    AdminAlert(
        "call_protection_silent",
        "household",
        N_("Call protection stopped"),
        N_(
            "A household member's phone stopped reporting calls to Push "
            "Protection while it is still on the network (the phone closed "
            "the app or protection was switched off)."
        ),
        "medium",
    ),
    AdminAlert(
        "member_enrolled",
        "household",
        N_("Household member added a passkey"),
        N_("Someone used an enrolment link to create their passkey."),
        "low",
    ),
    AdminAlert(
        "user_changed",
        "household",
        N_("Account created, disabled or deleted"),
        N_("An admin created, disabled or deleted an account."),
        "low",
        default_enabled=False,
    ),
    AdminAlert(
        "update_available",
        "system",
        N_("Update available"),
        N_("A new signed GADNET release is ready to install."),
        "low",
    ),
    AdminAlert(
        "update_result",
        "system",
        N_("Update installed or rolled back"),
        N_(
            "An update was installed, failed, or the router went back to the "
            "previous release."
        ),
        "medium",
    ),
    AdminAlert(
        "update_refused",
        "system",
        N_("Update refused"),
        N_(
            "The router refused a release: bad signature, stale vulnerability "
            "report or untrusted key."
        ),
        "high",
    ),
    AdminAlert(
        "system_health",
        "system",
        N_("System fault"),
        N_(
            "The database stopped answering, a backup failed its integrity "
            "check, or a critical error occurred."
        ),
        "high",
    ),
    AdminAlert(
        "disk_space",
        "system",
        N_("Low disk space or memory"),
        N_("The memory card, memory or CPU crossed its warning level."),
        "medium",
    ),
    AdminAlert(
        "dns_failopen",
        "system",
        N_("DNS filtering suspended"),
        N_(
            "The DNS policy resolver stopped answering, so devices use DNS "
            "without filtering until it recovers. Also sent on recovery."
        ),
        "high",
    ),
    AdminAlert(
        "service_health",
        "system",
        N_("Service restarted or down"),
        N_(
            "A router service stopped or stopped answering and the service "
            "guard restarted it, gave up on it, or restarted the router."
        ),
        "high",
    ),
    AdminAlert(
        "network_port",
        "system",
        N_("New network port"),
        N_(
            "A network port appeared, for example a USB Ethernet adapter. It "
            "stays unused until you choose its role on the Ports page. Also "
            "sent for an adapter the router has no driver for."
        ),
        "medium",
    ),
    AdminAlert(
        "lan_tx_stall",
        "system",
        N_("Network port stopped sending"),
        N_(
            "A wired LAN port still receives but has sent nothing for a few "
            "minutes, for example a USB Ethernet adapter after a reset, so the "
            "devices behind it cannot reach the router. Also sent on recovery."
        ),
        "high",
    ),
    AdminAlert(
        "network_loop",
        "system",
        N_("Network loop"),
        N_(
            "Two cables closed a loop, for example two router ports into one "
            "switch. Sent when the router blocks one of the ports, or only "
            "sees the loop when blocking is switched off."
        ),
        "high",
    ),
    AdminAlert(
        "wan_switch_result",
        "system",
        N_("Internet port changed or restored"),
        N_(
            "The internet (WAN) port was moved to another port, or the change "
            "was undone because it was not confirmed in time."
        ),
        "high",
    ),
    AdminAlert(
        "wan_failover",
        "system",
        N_("Internet moved to the spare link"),
        N_(
            "The internet link stopped answering and the router switched to "
            "the spare uplink, or it went back once the main link recovered."
        ),
        "high",
    ),
    AdminAlert(
        "hardware_health",
        "system",
        N_("Overheating or weak power supply"),
        N_(
            "The router is too hot, or its power supply delivers too little "
            "voltage and the processor is slowed down."
        ),
        "high",
    ),
    AdminAlert(
        "backup_health",
        "system",
        N_("Backup failed"),
        N_(
            "The nightly backup or the weekly restore test of the off-device "
            "backup failed."
        ),
        "high",
    ),
    AdminAlert(
        "redis_memory",
        "system",
        N_("Database memory nearly full"),
        N_(
            "The router's database is close to its memory limit or has "
            "started dropping data to stay under it."
        ),
        "medium",
    ),
    AdminAlert(
        "federation_key",
        "threats",
        N_("Trusted router key event"),
        N_(
            "A trusted router's key may have been stolen: it reported a "
            "compromised key, used a key it had retired, or two different keys "
            "claimed to succeed it. The router is suspended until you verify "
            "it again."
        ),
        "high",
    ),
    AdminAlert(
        "wp_agent_fim",
        "threats",
        N_("WordPress file integrity alert"),
        N_(
            "A monitored WordPress host reported an unexpected file change, "
            "core modification, or executable script inside an uploads folder."
        ),
        "critical",
    ),
    AdminAlert(
        "wp_agent_db",
        "threats",
        N_("WordPress database anomaly"),
        N_(
            "A monitored WordPress database reported a new administrator, "
            "role escalation, sudden account spike, or critical option change."
        ),
        "critical",
    ),
    AdminAlert(
        "wp_agent_release",
        "threats",
        N_("WordPress release verification failed"),
        N_(
            "A monitored WordPress host failed core checksum verification "
            "or Ed25519 release manifest signature validation."
        ),
        "critical",
    ),
    AdminAlert(
        "wp_agent_offline",
        "system",
        N_("WordPress agent went silent"),
        N_(
            "A monitored WordPress host stopped sending heartbeats past its "
            "configured dead-man's switch timeout."
        ),
        "high",
    ),
    AdminAlert(
        "wp_agent_health",
        "system",
        N_("WordPress monitoring is incomplete"),
        N_(
            "A monitored WordPress host cannot check its files, database or "
            "processes, lost reports, or started again without its saved state."
        ),
        "high",
    ),
    AdminAlert(
        "wp_agent_proc",
        "threats",
        N_("WordPress runtime behavior alert"),
        N_(
            "A monitored WordPress host detected suspicious runtime process "
            "execution, a reverse shell, or an unexpected outbound C2 connection."
        ),
        "critical",
    ),
    AdminAlert(
        "wp_agent_vuln",
        "threats",
        N_("Known vulnerability in WordPress"),
        N_(
            "WordPress, a plugin or a theme on a monitored host has a published "
            "vulnerability in the installed version."
        ),
        "high",
    ),
    AdminAlert(
        "wp_agent_web",
        "threats",
        N_("Attack on a WordPress site"),
        N_(
            "The access log of a monitored WordPress host shows a sign-in after "
            "many wrong passwords, a downloaded sensitive file or a program "
            "started from the uploads directory."
        ),
        "critical",
    ),
    AdminAlert(
        "wp_agent_site",
        "threats",
        N_("WordPress site does not work"),
        N_(
            "A monitored WordPress site does not answer from outside, or its "
            "certificate ends soon or is not trusted."
        ),
        "high",
    ),
)

ALERTS_BY_ID: dict[str, AdminAlert] = {a.id: a for a in ALERTS}
ALERTS_BY_SETTING_KEY: dict[str, AdminAlert] = {a.setting_key: a for a in ALERTS}

_LEGACY_SWITCHES: dict[str, str] = {"update_available": "UPDATE_NOTIFY_PUSH"}

_cache: tuple[float, dict[str, str]] | None = None


def _read_switches() -> dict[str, str]:
    global _cache
    now = time.monotonic()
    if _cache is not None and now - _cache[0] < _TOGGLE_CACHE_SECONDS:
        return _cache[1]
    try:
        from api.core.config import _load_system_conf

        values = _load_system_conf()
    except Exception:  # noqa: BLE001
        from api.core.config import SYSTEM_CONFIG

        values = dict(SYSTEM_CONFIG)
    _cache = (now, values)
    return values


def invalidate_cache() -> None:
    global _cache
    _cache = None


def _parse_level(raw: str | None, alert: AdminAlert) -> AlertLevel:
    if raw is None:
        return alert.default_level
    value = str(raw).strip().lower()
    if value in ALERT_LEVELS:
        return value  # type: ignore[return-value, unused-ignore]
    if value in {"false", "0", "no"}:
        return "off"
    if value in {"true", "1", "yes", "on"}:
        return "alert" if alert.severity in ("high", "critical") else "info"
    return alert.default_level


def alert_level(alert_id: str) -> AlertLevel:
    alert = ALERTS_BY_ID.get(alert_id)
    if alert is None:
        logger.warning("Unknown admin alert id %r; delivering", alert_id)
        return "alert"
    return _catalogued_level(alert, _read_switches() if not alert.locked else {})


def _catalogued_level(alert: AdminAlert, switches: dict[str, str]) -> AlertLevel:
    if alert.locked:
        return "alert"
    raw = switches.get(alert.setting_key)
    if raw is None and alert.id in _LEGACY_SWITCHES:
        raw = switches.get(_LEGACY_SWITCHES[alert.id])
    return _parse_level(raw, alert)


def configured_alert_levels() -> dict[str, AlertLevel] | None:
    switches = _read_switches()
    if not switches:
        return None
    return {alert.id: _catalogued_level(alert, switches) for alert in ALERTS}


def configured_alert_level(alert_id: str) -> AlertLevel | None:
    alert = ALERTS_BY_ID.get(alert_id)
    if alert is None:
        return None
    if alert.locked:
        return "alert"
    switches = _read_switches()
    return _catalogued_level(alert, switches) if switches else None


def alert_enabled(alert_id: str) -> bool:
    return alert_level(alert_id) != "off"


def resolve_alert_id(alert_id: str | None, notification_type: str) -> str | None:
    if alert_id:
        return alert_id
    if notification_type in ALERTS_BY_ID:
        return notification_type
    return None


__all__ = [
    "ALERTS",
    "ALERT_LEVELS",
    "ALERTS_BY_ID",
    "ALERTS_BY_SETTING_KEY",
    "GROUP_LABELS",
    "SETTING_PREFIX",
    "AdminAlert",
    "AlertLevel",
    "alert_enabled",
    "alert_level",
    "configured_alert_level",
    "configured_alert_levels",
    "invalidate_cache",
    "resolve_alert_id",
]
