import asyncio

from ...network.dns_filter.parsers import normalize_domain
from .browser_simulation import _MAC, _VERDICTS, browser_simulation_snapshot
from .device_access import device_internet_runtime_snapshot, device_internet_snapshot
from .device_dns import named_device_dns_observation
from .device_network_state import dns_lease_evidence
from .status_sources import optional_read


async def browser_diagnostics_snapshot(
    name: str,
    mac: str,
    target: str | None,
    language: str,
    *,
    requester_ip: str | None = None,
) -> dict:
    en = language == "en"
    domain = normalize_domain(target) if target and "*" not in target else None
    unknown_device = (
        "The router could not confirm the device. Specify its name."
        if en
        else "Router nie potwierdził urządzenia. Podaj jego nazwę."
    )
    if domain is None:
        message = "Specify one domain name." if en else "Podaj jedną nazwę domeny."
        return {"success": False, "message": message}
    if not _MAC.fullmatch(mac):
        return {"success": False, "message": unknown_device}

    lease = None
    if requester_ip is not None:
        lease = await optional_read(dns_lease_evidence(mac), timeout=1.5)
        if lease is None or lease.ip != requester_ip:
            return {"success": False, "message": unknown_device}

    simulation, observation, internet, installed = await asyncio.gather(
        optional_read(
            browser_simulation_snapshot(name, mac, domain, language), timeout=3.0
        ),
        optional_read(
            named_device_dns_observation(name, mac, domain, language), timeout=3.0
        ),
        optional_read(device_internet_snapshot(name, mac, language), timeout=1.5),
        optional_read(
            device_internet_runtime_snapshot(name, mac, language), timeout=2.2
        ),
    )
    if (
        requester_ip is not None
        and await optional_read(dns_lease_evidence(mac), timeout=1.5) != lease
    ):
        return {"success": False, "message": unknown_device}

    simulation = simulation or {}
    observation = observation or {}
    internet = internet or {}
    installed = installed or {}
    verdict = (simulation.get("data") or {}).get("verdict", "unavailable")
    configured = _VERDICTS[verdict][en]
    lines = [
        (
            f"{name}, {domain}. Zone and DNS list simulation — {configured}."
            if en
            else f"{name}, {domain}. Symulacja strefy i list DNS — {configured}."
        )
    ]
    lines.append(
        observation["message"].removeprefix(f"{name}. ")
        if observation.get("message")
        else (
            "The recorded DNS decision is unavailable."
            if en
            else "Zapis decyzji DNS jest niedostępny."
        )
    )
    lines.append(
        internet["message"].removeprefix(f"{name} — ").removeprefix(f"{name}. ")
        if internet.get("message")
        else (
            "The direct internet access policy is unavailable."
            if en
            else "Polityka bezpośredniego dostępu do internetu jest niedostępna."
        )
    )
    lines.append(
        installed["message"].removeprefix(f"{name}. ")
        if installed.get("message")
        else (
            "The installed IPv4 Internet Access rules could not be verified."
            if en
            else "Nie udało się potwierdzić załadowanych reguł dostępu do internetu IPv4."
        )
    )
    lines.append(
        "Reaching the website and its HTTP or TLS response remain unverified."
        if en
        else "Osiągalność strony i jej odpowiedź HTTP lub TLS pozostają niezweryfikowane."
    )
    return {
        "success": bool(
            simulation.get("success")
            or observation.get("success")
            or internet.get("success")
            or installed.get("success")
        ),
        "message": "\n".join(lines),
        "data": {
            "basis": "browser_diagnostics",
            "domain": domain,
            "zone_dns_simulation": verdict,
            "dns_observation": observation.get("data") or {"status": "unavailable"},
            "direct_internet_policy": internet.get("data") or {"access": "unavailable"},
            "installed_ipv4_internet_access": installed.get("data")
            or {"path": "unavailable"},
        },
    }
