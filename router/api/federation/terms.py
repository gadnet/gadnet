from __future__ import annotations

import ipaddress
import json
import secrets
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError, field_validator

from . import protocol as P
from . import service as S
from .crypto import FederationSignatureError

RELAY_MODES = ("router", "custom")
_NO_USE_ZONES = frozenset({"isolation"})


MAX_PEER_HOSTS = 8


def max_offered_services() -> int:
    return S._int_setting(
        "FEDERATION_MAX_SERVICES_PER_PARTNER", 32, 1, P.MAX_OFFERED_SERVICES
    )


_DEFAULT_SCHEME_PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443}
_WEB_PROTOCOLS = frozenset({"http", "https"})


def service_url(
    protocol: str, host: str, port: int, entry_path: str | None = None
) -> str | None:
    default_port = _DEFAULT_SCHEME_PORTS.get(protocol)
    if (
        default_port is None
        or not host
        or not isinstance(port, int)
        or isinstance(port, bool)
    ):
        return None
    if not 1 <= port <= 65535:
        return None
    display_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    port_suffix = "" if port == default_port else f":{port}"
    path_suffix = ""
    if protocol in _WEB_PROTOCOLS and entry_path and entry_path != "/":
        path_suffix = entry_path
    return f"{protocol}://{display_host}{port_suffix}{path_suffix}"


def _validate_entry_path(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("entry path must be a string")
    text = value.strip()
    if not text:
        return None
    if len(text) > 256 or not text.startswith("/"):
        raise ValueError("entry path must start with / and be at most 256 characters")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in text):
        raise ValueError("entry path must contain printable ASCII without whitespace")
    if "#" in text or "\\" in text:
        raise ValueError("entry path must not contain # or \\")
    path_only = text.split("?", 1)[0]
    if ".." in path_only.split("/"):
        raise ValueError("entry path must not contain parent-directory segments")
    return text


class LocalService(P.OfferedService):

    target_host: str
    peer_hosts: list[str] = []
    entry_path: str | None = None
    upstream_host: str | None = None
    upstream_cert_sha256: str | None = None

    @field_validator("entry_path", mode="before")
    @classmethod
    def _clean_entry_path(cls, value: Any) -> str | None:
        return _validate_entry_path(value)

    @field_validator("upstream_host", mode="before")
    @classmethod
    def _clean_upstream_host(cls, value: Any) -> str | None:
        from .web_proxy import normalise_upstream_host

        return normalise_upstream_host(value)

    @field_validator("upstream_cert_sha256", mode="before")
    @classmethod
    def _clean_upstream_cert(cls, value: Any) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        if not text:
            return None
        return S.normalise_fingerprint(text)


def _zones() -> dict[str, dict[str, Any]]:
    from ..network.ports.zones import zones

    return zones()


def _excluded_targets() -> frozenset[str]:
    from ..browser.remote_config import EXCLUDED_ZONES

    return EXCLUDED_ZONES


def usable_zones() -> list[dict[str, str]]:
    return [
        {"id": zid, "name": str(zone.get("name") or zid)}
        for zid, zone in sorted(_zones().items())
        if zid not in _NO_USE_ZONES
    ]


def zone_networks(
    zone: dict[str, Any],
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    try:
        if zone.get("flat_range") is None:
            subnet = zone.get("subnet")
            return [ipaddress.ip_network(str(subnet), strict=False)] if subnet else []
        first, last = (ipaddress.IPv4Address(str(a)) for a in zone["flat_range"])
        return list(ipaddress.summarize_address_range(first, last))
    except ValueError:
        return []


def _target_zone_info(host: str) -> tuple[str | None, dict[str, Any] | None]:
    address = ipaddress.ip_address(host)
    for zid, zone in _zones().items():
        if any(address in net for net in zone_networks(zone)):
            return zid, zone
    return None, None


def _in_any_subnet(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    for zone in _zones().values():
        try:
            if address in ipaddress.ip_network(str(zone.get("subnet")), strict=False):
                return True
        except ValueError:
            continue
    return False


def _router_addresses() -> set[str]:
    try:
        from ..browser.remote_admission import _router_addresses as _ra

        return set(_ra())
    except Exception:  # noqa: BLE001
        return set()


def _check_target(host: str) -> str:
    try:
        address = ipaddress.ip_address(host.strip())
    except ValueError as exc:
        raise S.FederationError("service_target") from exc
    if address.version != 4:
        raise S.FederationError("service_target")
    zone_id, zone = _target_zone_info(str(address))
    if zone_id is None or zone is None or zone_id in _excluded_targets():
        raise S.FederationError("service_target_zone")
    try:
        net = ipaddress.ip_network(str(zone["subnet"]), strict=False)
    except (KeyError, ValueError) as exc:
        raise S.FederationError("service_target_zone") from exc
    if net.prefixlen <= 30:
        if address in (net.network_address, net.broadcast_address):
            raise S.FederationError("service_target_zone")
        raw_gw = zone.get("gateway")
        try:
            gateway = (
                ipaddress.ip_address(str(raw_gw)) if raw_gw else next(iter(net.hosts()))
            )
        except (ValueError, StopIteration):
            gateway = None
        if gateway is not None and address == gateway:
            raise S.FederationError("service_target_zone")
    if str(address) in _router_addresses():
        raise S.FederationError("service_target_zone")
    return str(address)


def _check_relay(raw: Any) -> dict[str, Any]:
    from ..browser.remote_config import normalise_relay_url

    raw = raw if isinstance(raw, dict) else {}
    mode = raw.get("mode") or "router"
    if mode not in RELAY_MODES:
        raise S.FederationError("relay_invalid")
    if mode == "router":
        return {"mode": "router"}
    url = normalise_relay_url(raw.get("url"))
    if url is None:
        raise S.FederationError("relay_invalid")
    certificate = str(raw.get("certificate_sha256") or "").strip()
    result: dict[str, Any] = {"mode": "custom", "url": url, "certificate_sha256": None}
    if certificate:
        result["certificate_sha256"] = S.normalise_fingerprint(certificate)
    return result


def resolve_relay(config: Any) -> P.OfferRelay:
    from ..browser.remote_config import relay_url

    config = config if isinstance(config, dict) else {"mode": "router"}
    if config.get("mode") == "custom" and config.get("url"):
        return P.OfferRelay(
            url=str(config["url"]),
            certificate_sha256=config.get("certificate_sha256"),
        )
    return P.OfferRelay(url=relay_url())


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def check_received_relay(relay: P.OfferRelay | dict[str, Any] | None) -> None:
    from ..browser.remote_config import normalise_relay_url

    if relay is None:
        return
    url = relay.url if isinstance(relay, P.OfferRelay) else relay.get("url")
    if normalise_relay_url(url) is None:
        raise S.FederationError("offer_relay_invalid")
    host = _host_of(str(url))
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return
    if (
        address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address.is_multicast
        or _in_any_subnet(address)
        or _in_service_subnet(address)
    ):
        raise S.FederationError("offer_relay_invalid")


def _in_service_subnet(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    raw = str(S._get_system_value("FEDERATION_SERVICE_SUBNET", "198.18.77.0/24"))
    try:
        return address in ipaddress.ip_network(raw, strict=False)
    except (TypeError, ValueError):
        return True


def _setting_hosts(*names: str) -> set[str]:
    hosts: set[str] = set()
    for name in names:
        for item in str(S._get_system_value(name, "") or "").split():
            host = _host_of(item) if "://" in item else item.lower().rstrip(".")
            if host:
                hosts.add(host)
    return hosts


def protected_names() -> frozenset[str]:
    from ..browser.remote_config import relay_url
    from ..network.dns_filter.unbound_config_generator import (
        DOH_CANARY_HOST,
        PRIVATE_RELAY_HOSTS,
    )
    from ..network.doh_blocklist import DOH_HOSTNAMES

    names = {*DOH_HOSTNAMES, DOH_CANARY_HOST, *PRIVATE_RELAY_HOSTS}
    names |= _setting_hosts(
        "UPDATE_MANIFEST_URL",
        "UPDATE_ENROLLMENT_URL",
        "NTP_SERVERS",
        "NTP_POOL_PRIMARY",
        "NTP_POOL_SECONDARY",
        "NTP_SERVERS_FALLBACK",
        "NTP_NTS_SERVERS",
    )
    names.add(_host_of(relay_url()))
    return frozenset(n for n in names if n)


def name_refusal(name: str) -> str | None:
    name = name.strip().lower().rstrip(".")
    try:
        from ..network.dns_filter.local_records_models import (
            is_reserved_router_hostname,
        )

        if is_reserved_router_hostname(name):
            return "name_reserved"
        protected = protected_names()
    except Exception:  # noqa: BLE001
        return "name_reserved"
    if any(name == p or name.endswith("." + p) for p in protected):
        return "name_protected"
    return None


def _offer_names(offer: Any) -> set[str]:
    if not isinstance(offer, dict):
        return set()
    return {
        str(svc["public_name"])
        for svc in offer.get("services") or []
        if isinstance(svc, dict) and svc.get("public_name")
    }


def name_prefix(entry: dict[str, Any]) -> str:
    prefix = str(entry.get("name_prefix") or "")
    if len(prefix) == P.NAME_PREFIX_CHARS:
        return prefix
    return str(entry.get("fingerprint") or "")[: P.NAME_PREFIX_CHARS]


def own_prefix(entry: dict[str, Any], own_fingerprint: str) -> str:
    prefix = str(entry.get("own_prefix") or "")
    if len(prefix) == P.NAME_PREFIX_CHARS:
        return prefix
    return own_fingerprint[: P.NAME_PREFIX_CHARS]


def published_refusal(fingerprint: str, name: str) -> str | None:
    published = P.partner_name(fingerprint, name)
    if published is None:
        return "name_too_long"
    return name_refusal(published)


def pending_names(entry: dict[str, Any]) -> list[str]:
    approved = set(entry.get("approved_names") or [])
    prefix = name_prefix(entry)
    return sorted(
        n
        for n in _offer_names(entry.get("received_offer"))
        if n not in approved and published_refusal(prefix, n) is None
    )


def approve_names(fingerprint: str, names: Any) -> dict[str, Any]:
    fingerprint = S.normalise_fingerprint(fingerprint)
    if not isinstance(names, list) or len(names) > P.MAX_OFFERED_SERVICES:
        raise S.FederationError("names_invalid")
    wanted = sorted({str(n).strip().lower().rstrip(".") for n in names})
    with S._lock:
        routers = S.routers_for_update()
        entry = _find(routers, fingerprint)
        offered = _offer_names(entry.get("received_offer"))
        for name in wanted:
            if name not in offered:
                raise S.FederationError("name_not_offered")
            refusal = published_refusal(name_prefix(entry), name)
            if refusal is not None:
                raise S.FederationError(refusal)
        entry["approved_names"] = wanted
        S._write_trusted(routers)
    return public_view(entry, own_fingerprint=S.own_fingerprint())


def _find(routers: list[dict[str, Any]], fingerprint: str) -> dict[str, Any]:
    for entry in routers:
        if entry.get("fingerprint") == fingerprint:
            return entry
    raise S.FederationError("router_not_found")


def _services(raw: Any) -> list[LocalService]:
    if not isinstance(raw, list) or len(raw) > max_offered_services():
        raise S.FederationError("services_limit")
    result: list[LocalService] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise S.FederationError("service_invalid")
        data = dict(item)
        data["id"] = str(data.get("id") or secrets.token_hex(4))
        data["target_host"] = _check_target(str(data.get("target_host") or ""))
        peers = data.get("peer_hosts") or []
        if not isinstance(peers, list) or len(peers) > MAX_PEER_HOSTS:
            raise S.FederationError("service_invalid")
        data["peer_hosts"] = sorted(
            {_check_target(str(h)) for h in peers} - {data["target_host"]}
        )
        try:
            service = LocalService.model_validate(data)
        except ValidationError as exc:
            raise S.FederationError("service_invalid", str(exc)) from exc
        if service.protocol == "turn" and not service.public_name:
            raise S.FederationError("service_turn_name")
        if service.protocol != "turn" and service.peer_hosts:
            raise S.FederationError("service_invalid")
        if service.entry_path is not None and service.protocol not in _WEB_PROTOCOLS:
            raise S.FederationError("service_invalid")
        if service.upstream_host is not None and service.protocol not in _WEB_PROTOCOLS:
            raise S.FederationError("service_invalid")
        if service.upstream_cert_sha256 is not None and (
            service.protocol != "https" or not service.upstream_host
        ):
            raise S.FederationError("service_invalid")
        if service.protocol == "https" and service.upstream_host:
            from .web_proxy import local_tls_eligible

            if not service.public_name or not local_tls_eligible(service.public_name):
                raise S.FederationError("service_upstream_local_name")
        key = service.id
        if key in seen:
            raise S.FederationError("service_invalid")
        seen.add(key)
        result.append(service)
    return result


def set_terms(
    fingerprint: str, services: Any, allowed_zones: Any, relay: Any
) -> dict[str, Any]:
    fingerprint = S.normalise_fingerprint(fingerprint)
    offered = _services(services)
    usable = {z["id"] for z in usable_zones()}
    zones = sorted({str(z) for z in (allowed_zones or [])})
    if any(z not in usable for z in zones):
        raise S.FederationError("zone_unknown")
    relay_config = _check_relay(relay)
    with S._lock:
        routers = S.routers_for_update()
        entry = _find(routers, fingerprint)
        entry["offered"] = [s.model_dump(mode="json") for s in offered]
        entry["allowed_zones"] = zones
        entry["relay"] = relay_config
        entry["terms_changed_at"] = P.iso(datetime.now(UTC))
        S._write_trusted(routers)
    return public_view(entry, own_fingerprint=S.own_fingerprint())


def relay_config_for(fingerprint: str) -> dict[str, Any]:
    fingerprint = S.normalise_fingerprint(fingerprint)
    entry = _find(S.trusted_routers(), fingerprint)
    relay = entry.get("relay")
    return dict(relay) if isinstance(relay, dict) else {"mode": "router"}


def create_offer(
    fingerprint: str, transport: dict[str, Any] | None = None
) -> dict[str, Any]:
    fingerprint = S.normalise_fingerprint(fingerprint)
    key = S.ensure_key()
    with S._lock:
        routers = S.routers_for_update()
        entry = _find(routers, fingerprint)
        number = int(entry.get("offer_number") or 0) + 1
        services = []
        for item in entry.get("offered") or []:
            try:
                local = LocalService.model_validate(item)
            except ValidationError:
                continue
            services.append(
                local.model_dump(
                    mode="json",
                    exclude={
                        "target_host",
                        "peer_hosts",
                        "entry_path",
                        "upstream_host",
                        "upstream_cert_sha256",
                    },
                )
            )
        doc: P.ServiceOffer = P.sign_document(
            P.ServiceOffer,
            key,
            P.LABEL_OFFER,
            router_key=key.public.to_json(),
            router_name=S.router_name(),
            recipient=fingerprint,
            number=number,
            issued_at=P.iso(datetime.now(UTC)),
            services=services,
            relay=(
                P.OfferRelay(**transport)
                if transport
                else resolve_relay(entry.get("relay"))
            ).model_dump(mode="json"),
        )
        result = dict(doc.model_dump(mode="json"))
        if len(json.dumps(result, indent=2).encode()) > P.MAX_DOCUMENT_BYTES:
            raise S.FederationError("offer_too_large")
        entry["offer_number"] = number
        S._write_trusted(routers)
    return result


def import_offer(raw: str) -> P.ServiceOffer:
    try:
        doc: P.ServiceOffer = P.load(P.ServiceOffer, raw)
        sender = doc.verify_self().fingerprint
    except P.FederationDocumentError as exc:
        raise S.FederationError("offer_invalid", str(exc)) from exc
    except FederationSignatureError as exc:
        raise S.FederationError("offer_invalid", str(exc)) from exc
    own = S.ensure_key().public.fingerprint
    if doc.recipient != own:
        raise S.FederationError("offer_not_ours")
    check_received_relay(doc.relay)
    with S._lock:
        routers = S.routers_for_update()
        try:
            entry = _find(routers, sender)
        except S.FederationError as exc:
            raise S.FederationError("offer_unknown_router") from exc
        previous = entry.get("received_offer") or {}
        floor = max(int(previous.get("number") or 0), S.offer_floor(sender))
        if doc.number <= floor:
            raise S.FederationError("offer_older")
        entry["received_offer"] = doc.model_dump(mode="json")
        entry["received_at"] = P.iso(datetime.now(UTC))
        offered = _offer_names(entry["received_offer"])
        entry["approved_names"] = sorted(
            n for n in entry.get("approved_names") or [] if n in offered
        )
        S._write_trusted(routers)
    return doc


def public_view(
    entry: dict[str, Any], own_fingerprint: str | None = None
) -> dict[str, Any]:
    view = {k: v for k, v in entry.items() if k != "received_offer"}
    view.setdefault("offered", [])
    view.setdefault("allowed_zones", [])
    view.setdefault("relay", {"mode": "router"})
    view["suspended"] = bool(entry.get("suspended"))
    view["suspended_at"] = entry.get("suspended_at")
    view["suspended_by"] = entry.get("suspended_by")
    view["suspended_reason"] = str(entry.get("suspended_reason") or "")
    view["passport_problem"] = S.passport_revocation_problem(entry)
    prefix = name_prefix(entry)
    partner_own_prefix = (
        own_prefix(entry, own_fingerprint)
        if own_fingerprint
        else (str(entry.get("own_prefix") or "") or None)
    )
    view["own_prefix"] = partner_own_prefix
    offered_links: list[dict[str, Any]] = []
    for svc in view["offered"]:
        if not isinstance(svc, dict):
            continue
        proto = str(svc.get("protocol") or "")
        port = svc.get("port")
        if not proto or not isinstance(port, int) or isinstance(port, bool):
            continue
        pub_name = svc.get("public_name") or None
        published = (
            P.partner_name(partner_own_prefix, pub_name)
            if pub_name and partner_own_prefix
            else None
        )
        entry_path = svc.get("entry_path") or None
        upstream_host = svc.get("upstream_host") or None
        offered_links.append(
            {
                "id": svc.get("id"),
                "name": svc.get("name"),
                "protocol": proto,
                "port": port,
                "public_name": pub_name,
                "published_name": published,
                "entry_path": entry_path,
                "upstream_host": upstream_host,
                "url": (
                    service_url(proto, published, port, entry_path)
                    if published
                    else None
                ),
            }
        )
    view["offered_links"] = offered_links
    offered_names = sorted(_offer_names(entry.get("received_offer")))
    view["approved_names"] = list(entry.get("approved_names") or [])
    view["pending_names"] = pending_names(entry)
    view["refused_names"] = {
        n: r for n in offered_names if (r := published_refusal(prefix, n))
    }
    view["published_names"] = {n: P.partner_name(prefix, n) for n in offered_names}
    offer = entry.get("received_offer")
    view["received"] = (
        {
            "number": offer.get("number"),
            "issued_at": offer.get("issued_at"),
            "received_at": entry.get("received_at"),
            "services": offer.get("services") or [],
            "relay": {
                k: v
                for k, v in (offer.get("relay") or {}).items()
                if k in ("url", "certificate_sha256")
            },
        }
        if isinstance(offer, dict)
        else None
    )
    return view
