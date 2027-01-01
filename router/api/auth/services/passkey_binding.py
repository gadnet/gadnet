import ipaddress
from datetime import UTC, datetime, timedelta
from typing import Any

from api.certificates.network.ip_binding import CertificateIPBinding
from api.core.exceptions import NetworkError


def _payload_match(
    expressions: list[Any], protocol: str, field: str, value: Any
) -> bool:
    for expression in expressions:
        if not isinstance(expression, dict):
            continue
        match = expression.get("match", {})
        if not isinstance(match, dict) or match.get("op") != "==":
            continue
        left = match.get("left", {})
        if not isinstance(left, dict):
            continue
        if left.get("payload") == {"protocol": protocol, "field": field} and str(
            match.get("right")
        ) == str(value):
            return True
    return False


async def refresh_current_grant(
    manager: Any,
    serial: str,
    username: str,
    client_ip: str,
    *,
    user_uuid: str | None = None,
) -> bool:
    from api.auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

    try:
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            return await _refresh_owned_grant(
                manager, serial, username, client_ip, user_uuid
            )
    except (TimeoutError, OSError):
        raise NetworkError("Passkey grant mutation could not be serialized") from None


async def _refresh_owned_grant(
    manager: Any, serial: str, username: str, client_ip: str, user_uuid: str | None
) -> bool:
    from api.core.database import db

    try:
        binding = await manager.get_owned_binding(
            serial, identifier_type="cert", username=username, user_uuid=user_uuid
        )
    except NetworkError:
        raise
    except Exception:
        raise NetworkError("Passkey binding owner could not be confirmed") from None
    if not isinstance(binding, CertificateIPBinding):
        return False
    now = datetime.now(UTC)
    if (
        binding.certificate_serial != serial
        or binding.device_uuid != serial
        or binding.username != username
        or binding.ip_address != client_ip
        or binding.zone != "admin"
        or not binding.firewall_rule_id
        or (
            binding.expires_at is not None
            and binding.expires_at <= now + timedelta(minutes=5)
        )
    ):
        return False
    reverse = await manager.get_identifiers_for_ip(client_ip)
    if reverse != {"device_uuid": serial, "certificate_serial": serial}:
        return False
    pin = await db.get(f"cert_pin:{serial}")
    if (
        not isinstance(pin, dict)
        or pin.get("username") != username
        or pin.get("status", "active") != "active"
        or pin.get("two_fa_method") != "passkey"
    ):
        return False
    ids = await db.get(f"firewall_cert_rules:{serial}")
    if (
        not isinstance(ids, list)
        or not 1 <= len(ids) <= 8
        or binding.firewall_rule_id not in ids
    ):
        return False

    if not await _confirm_live_grant_rules(db, ids, client_ip, now):
        return False
    try:
        confirmed = await manager.mark_2fa_verified(
            serial,
            method="webauthn",
            identifier_type="cert",
            expected_username=username,
            expected_user_uuid=user_uuid,
        )
    except Exception:
        raise NetworkError("Passkey second factor could not be confirmed") from None
    if confirmed is not True:
        raise NetworkError("Passkey second factor persistence was not confirmed")
    return True


async def _confirm_live_grant_rules(
    database: Any, rule_ids: list[str], client_ip: str, now: datetime
) -> bool:
    from api.core.config import _get_system_value
    from api.network.firewall_models import FirewallAction, FirewallChain, FirewallRule
    from api.network.firewall_nft import rule_chain, rule_tag
    from api.network.netfilter import nft

    admin_port = int(_get_system_value("GADNET_PORT", "8443"))
    roles: set[str] = set()
    chains: dict[str, list[Any]] = {}
    if any(not isinstance(rule_id, str) for rule_id in rule_ids):
        return False
    for rule_id in dict.fromkeys(rule_ids):
        record = await database.get(f"firewall_rule:{rule_id}")
        if not isinstance(record, dict):
            return False
        rule = FirewallRule(**record)
        if (
            rule.source_ip != client_ip
            or rule.action != FirewallAction.ACCEPT
            or (
                rule.expires_at is not None
                and rule.expires_at <= now + timedelta(minutes=5)
            )
        ):
            return False
        role = (
            "forward"
            if rule.chain == FirewallChain.FORWARD
            else (
                "admin"
                if rule.chain == FirewallChain.INPUT
                and rule.protocol == "tcp"
                and str(rule.dest_port) == str(admin_port)
                else None
            )
        )
        if role is None:
            return False
        chain = rule_chain(rule)
        if chain not in chains:
            chains[chain] = await nft.list_chain(chain)
        tag = rule_tag(rule.rule_id)
        if not any(
            (live.comment == tag or live.comment.startswith(tag + ":"))
            and live.verdict == "accept"
            and _payload_match(live.expr, "ip", "saddr", client_ip)
            and (
                role != "admin" or _payload_match(live.expr, "tcp", "dport", admin_port)
            )
            for live in chains[chain]
        ):
            return False
        roles.add(role)
    return roles == {"forward", "admin"}


async def confirm_passkey_publication_owners(
    manager: Any, serial: str, username: str, user_uuid: str | None
) -> None:
    for selector in ("cert", "uuid"):
        binding = await manager.get_owned_binding(
            serial, identifier_type=selector, username=username, user_uuid=user_uuid
        )
        if binding is None:
            continue
        if (
            not isinstance(binding, CertificateIPBinding)
            or binding.certificate_serial != serial
            or binding.device_uuid not in (None, serial)
        ):
            raise NetworkError("Passkey publication target belongs to another identity")


def confirm_new_passkey_binding(
    binding: Any, serial: str, username: str, user_uuid: str | None, client_ip: str
) -> None:
    if not isinstance(binding, CertificateIPBinding):
        raise NetworkError("Passkey publication receipt is unavailable")
    try:
        same_address = ipaddress.ip_address(binding.ip_address) == ipaddress.ip_address(
            client_ip
        )
    except (TypeError, ValueError):
        raise NetworkError("Passkey publication address is invalid") from None
    now = datetime.now(UTC)
    if (
        binding.certificate_serial != serial
        or binding.device_uuid != serial
        or binding.username != username
        or binding.user_uuid != user_uuid
        or not same_address
        or binding.zone != "admin"
        or not isinstance(binding.firewall_rule_id, str)
        or not binding.firewall_rule_id.strip()
        or binding.two_fa_verified is not True
        or binding.two_fa_method != "webauthn"
        or not isinstance(binding.two_fa_verified_at, datetime)
        or binding.two_fa_verified_at.utcoffset() is None
        or binding.two_fa_verified_at > now
        or not isinstance(binding.expires_at, datetime)
        or binding.expires_at.utcoffset() is None
        or binding.expires_at <= now
    ):
        raise NetworkError(
            "Passkey publication receipt does not confirm the requested grant"
        )
