from __future__ import annotations

from typing import Any

from api.infrastructure.notifications.dispatch import notify_admin_alert


def _attr(user: Any, name: str) -> Any:
    if isinstance(user, dict):
        return user.get(name)
    return getattr(user, name, None)


def _is_admin(user: Any) -> bool:
    return "admin" in (_attr(user, "roles") or [])


async def announce_admin_sign_in(
    user: Any, *, client_ip: str | None, method: str, new_address: bool = False
) -> None:
    if not _is_admin(user):
        return
    username = _attr(user, "username") or "admin"
    where = client_ip or "an unknown address"
    body = f"{username} signed in with {method} from {where}."
    if new_address:
        body += " This address was not bound to the account before."
    await notify_admin_alert(
        "admin_login",
        event_key=f"{username}:{where}",
        title="Admin sign-in",
        body=body,
        severity="medium",
        cooldown_seconds=300,
        url="/admin/audit-logs",
    )


async def announce_admin_auth_failure(
    username: str | None, *, client_ip: str | None, reason: str
) -> None:
    where = client_ip or "an unknown address"
    await notify_admin_alert(
        "admin_auth_failure",
        event_key=f"{username or 'unknown'}:{where}",
        title="Failed admin sign-in",
        body=f"{reason} ({username or 'unknown account'}, from {where}).",
        severity="high",
        cooldown_seconds=900,
        url="/admin/audit-logs",
    )


__all__ = ["announce_admin_auth_failure", "announce_admin_sign_in"]
