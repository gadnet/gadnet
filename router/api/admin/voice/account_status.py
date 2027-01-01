import asyncio
import os
import re
from collections.abc import Awaitable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from starlette.requests import Request

from ...auth.constants import HOUSEHOLD_SESSION_SCOPE, SESSION_SCOPE_CLAIM
from ...auth.models import User
from ...auth.roles.models import RoleDefaults
from ...core.clock_floor import CLOCK_SANITY_FLOOR
from .dispatcher import ExecutionResult
from .status_sources import optional_read, read_runtime_record

_SESSION_CHECK_STATUS_PATH = (
    Path(os.environ.get("GADNET_RUN_DIR", "/run/gadnet")) / "session-checker.status"
)
_SESSION_CHECK_STATUS = re.compile(
    rb"1 ([1-9][0-9]{0,11}) (completed|failed) (broker|cli) (0|[1-9][0-9]{0,11})\n"
)
_SESSION_CHECK_EXPECTED_AGE = 180


def _reply(operation: str, message: str, details: dict) -> ExecutionResult:
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


async def role_snapshot(language: str) -> ExecutionResult:
    from ...auth.roles.store import role_store

    en = language == "en"
    roles = await optional_read(role_store.list_roles(require_complete=True))
    if not roles:
        message = "No roles were reported." if en else "Odczyt nie zwrócił żadnych ról."
        return _reply("get_roles_status", message, {})
    shown = roles[:12]
    memberships = await asyncio.gather(
        *(
            optional_read(role_store.members(role.slug, require_complete=True))
            for role in shown
        )
    )
    lines = [
        (
            f"Household policy roles — {len(roles)}."
            if en
            else f"Role polityk domowych — {len(roles)}."
        )
    ]
    rows = []
    for role, members in zip(shown, memberships, strict=True):
        count = len(members) if members is not None else None
        rows.append({"name": role.name, "member_count": count})
        if count is None:
            lines.append(
                f"{role.name} — member count unavailable."
                if en
                else f"{role.name} — liczba członków niedostępna."
            )
        else:
            lines.append(f"{role.name} — {count}.")
    if len(roles) > len(shown):
        lines.append(
            "Open Roles for the full list."
            if en
            else "Pełną listę znajdziesz w sekcji Role."
        )
    return _reply(
        "get_roles_status", "\n".join(lines), {"roles": rows, "total_roles": len(roles)}
    )


async def _admin_session_count(username: str | None = None) -> int:
    from ...auth.session import session_manager

    sessions = await session_manager.snapshot_sessions(
        active_only=True, strict=True, validate_records=True, scan_count=500
    )
    now = datetime.now(UTC)
    return len(
        {
            (session.user_id, session.ip_address)
            for session in sessions
            if (username is None or session.user_id == username)
            and datetime.fromisoformat(session.expires_at) > now
        }
    )


async def session_snapshot(language: str) -> ExecutionResult:
    from ...auth.user_context import user_context_authenticator

    en = language == "en"
    admin, devices, policies = await asyncio.gather(
        optional_read(_admin_session_count()),
        optional_read(
            user_context_authenticator.get_active_session_records(require_complete=True)
        ),
        optional_read(
            user_context_authenticator.get_total_policies_count(require_complete=True)
        ),
    )
    details = {}
    lines = []
    for key, label, count in (
        ("admin_sessions", "Admin sessions" if en else "Sesje administratorów", admin),
        (
            "device_sessions",
            "Device sessions" if en else "Sesje urządzeń",
            len(devices) if devices is not None else None,
        ),
        (
            "saved_session_policies",
            "Saved session policies" if en else "Zapisane polityki sesji",
            policies,
        ),
    ):
        if count is None:
            lines.append(
                f"{label} — unavailable." if en else f"{label} — brak odczytu."
            )
        else:
            details[key] = count
            lines.append(f"{label} — {count}.")
    return _reply("get_sessions_status", "\n".join(lines), details)


async def session_check_snapshot(language: str) -> ExecutionResult:
    operation = "get_session_check_status"
    en = language == "en"
    match = await optional_read(
        asyncio.to_thread(
            read_runtime_record, _SESSION_CHECK_STATUS_PATH, _SESSION_CHECK_STATUS
        ),
        timeout=0.8,
    )
    now = datetime.now(UTC).timestamp()
    floor = CLOCK_SANITY_FLOOR.timestamp()
    if match is None or not floor <= int(match[1]) <= now:
        message = (
            "The scheduled portal session check result is unavailable."
            if en
            else "Brak wyniku okresowej kontroli sesji portalu."
        )
        return _reply(operation, message, {})
    finished, last_success = int(match[1]), int(match[4])
    age = int(now - finished)
    completed = match[2] == b"completed"
    state = (
        ("zakończona pomyślnie", "completed successfully")
        if completed
        else ("nieudana", "failed")
    )
    lines = [
        (
            f"Last recorded portal session check {age} s ago — {state[en]}."
            if en
            else f"Ostatnia zapisana kontrola sesji portalu {age} s temu — {state[en]}."
        )
    ]
    details: dict = {
        "recorded_at": datetime.fromtimestamp(finished, UTC).isoformat(),
        "age_seconds": age,
        "outcome": match[2].decode("ascii"),
        "method": match[3].decode("ascii"),
        "older_than_expected": age >= _SESSION_CHECK_EXPECTED_AGE,
    }
    if details["older_than_expected"]:
        lines.append(
            "This record is older than expected for the once-a-minute check."
            if en
            else "Zapis jest starszy niż oczekiwano przy kontroli co minutę."
        )
    if floor <= last_success <= finished:
        details["last_success_at"] = datetime.fromtimestamp(
            last_success, UTC
        ).isoformat()
        if not completed:
            success_age = int(now - last_success)
            lines.append(
                f"The last recorded success was {success_age} s ago."
                if en
                else f"Ostatnią udaną kontrolę zapisano {success_age} s temu."
            )
    return _reply(operation, "\n".join(lines), details)


async def passkeys_snapshot(
    username: str, user_uuid: str, language: str
) -> ExecutionResult:
    from ...auth.credentials import credential_manager

    en = language == "en"
    counts = await optional_read(
        credential_manager.count_registered_passkeys(username, user_uuid)
    )
    if counts is None:
        message = (
            "Your passkey count is unavailable."
            if en
            else "Liczba Twoich kluczy dostępu jest niedostępna."
        )
        return _reply("get_my_passkeys", message, {})
    total, active = counts
    message = (
        f"Your registered passkeys — {total}, of which {active} are enabled."
        if en
        else f"Twoje zarejestrowane klucze dostępu — {total}, włączone — {active}."
    )
    return _reply("get_my_passkeys", message, {"registered": total, "enabled": active})


async def passkey_use_snapshot(
    username: str, user_uuid: str, language: str
) -> ExecutionResult:
    from ...auth.credentials import credential_manager

    en = language == "en"
    operation = "get_my_last_passkey_use"
    observation = await optional_read(
        _read_passkey_use(
            credential_manager.latest_registered_passkey_use(username, user_uuid)
        ),
        timeout=1.5,
    )
    if observation is None:
        message = (
            "The last use of your registered passkeys could not be confirmed."
            if en
            else "Nie udało się potwierdzić ostatniego użycia Twoich zarejestrowanych kluczy dostępu."
        )
        return _reply(operation, message, {})
    stamp = observation["last_used_at"]
    if stamp is None:
        message = (
            "Your registered passkeys have no recorded use after registration."
            if en
            else "Brak zapisu użycia Twoich obecnie zarejestrowanych kluczy dostępu po ich rejestracji."
        )
    else:
        message = (
            f"The last recorded use of one of your registered passkeys was {stamp}."
            if en
            else f"Ostatnie odnotowane użycie jednego z Twoich zarejestrowanych kluczy dostępu: {stamp}."
        )
    return _reply(operation, message, observation)


async def _read_passkey_use(
    source: Awaitable[datetime | None],
) -> dict[str, str | None]:
    stamp = await source
    return {"last_used_at": stamp.isoformat() if stamp is not None else None}


def _admin_request_proof(request: Request) -> tuple[str, bool | None] | None:
    state = request.state
    identity = getattr(state, "user", None)
    user = getattr(state, "user_obj", None)
    username = getattr(user, "username", None)
    if (
        not username
        or getattr(user, "is_active", False) is not True
        or "admin" not in getattr(user, "roles", ())
        or getattr(state, "household_listener", False)
        or not isinstance(identity, dict)
        or identity.get("sub") != username
        or identity.get(SESSION_SCOPE_CLAIM) == HOUSEHOLD_SESSION_SCOPE
    ):
        return None

    if getattr(state, "cert_verified", False) is True:
        if getattr(state, "cert_username", None) != username:
            return None
        if (
            getattr(state, "webauthn_admin", False) is True
            and getattr(state, "auth_method", None) == "webauthn"
        ):
            return "passkey", None
        binding = getattr(state, "cert_binding", None)
        if (
            getattr(binding, "username", None) != username
            or getattr(binding, "two_fa_verified", False) is not True
        ):
            return None
        tls_verified = getattr(state, "tls_cert_verified", None)
        if tls_verified is True:
            return "client_certificate", True
        if tls_verified is False:
            return "certificate_session", False
        return None

    if (
        identity.get("type") == "access"
        and isinstance(identity.get("sid"), str)
        and identity["sid"]
        and identity.get("2fa_verified") is True
    ):
        method = identity.get("auth_method")
        if method == "webauthn":
            return "passkey", None
        if method in (
            "certificate",
            "certificate_pin",
            "certificate_2fa",
            "certificate_2fa_passkey",
        ) and identity.get("certificate_serial"):
            return "certificate_session", None
    return None


def current_admin_auth_snapshot(
    request: Request | None, language: str
) -> ExecutionResult:
    operation = "get_current_admin_auth"
    proof = _admin_request_proof(request) if request is not None else None
    en = language == "en"
    if proof is None:
        message = (
            "The authentication method for this admin request could not be confirmed."
            if en
            else "Nie udało się potwierdzić sposobu uwierzytelnienia tego żądania administracyjnego."
        )
        return _reply(operation, message, {})
    method, certificate = proof
    labels = {
        "passkey": (
            "To żądanie korzysta z uwierzytelnionej sesji klucza dostępu.",
            "This request uses an authenticated passkey session.",
        ),
        "client_certificate": (
            "Na tym połączeniu TLS zweryfikowano certyfikat klienta administratora.",
            "The administrator's client certificate was verified on this TLS connection.",
        ),
        "certificate_session": (
            "To żądanie korzysta z aktywnej sesji powiązanej z certyfikatem.",
            "This request uses a live certificate-bound session.",
        ),
    }
    message = labels[method][en]
    if certificate is False:
        message += (
            " The client presented no certificate on this connection."
            if en
            else " Klient nie przedstawił certyfikatu na tym połączeniu."
        )
    return _reply(
        operation,
        message,
        {"method": method, "client_certificate_verified": certificate},
    )


def current_admin_identity_snapshot(
    request: Request | None, user: User, language: str
) -> ExecutionResult:
    operation = "get_current_admin_identity"
    en = language == "en"
    if not user.is_active or not user.is_admin():
        message = (
            "No active administrator identity is available."
            if en
            else "Brak aktywnej tożsamości administratora."
        )
        return _reply(operation, message, {})
    message = (
        f"Current administrator account — {user.username}."
        if en
        else f"Bieżące konto administratora — {user.username}."
    )
    details = {"username": user.username, "roles": user.roles, "is_admin": True}
    if (
        request is not None
        and getattr(getattr(request.state, "user_obj", None), "username", None)
        == user.username
    ):
        auth = current_admin_auth_snapshot(request, language)
        if auth.success:
            message += " " + auth.message
            details.update(auth.details)
    return _reply(operation, message, details)


async def own_assistant_history_snapshot(user: User, language: str) -> ExecutionResult:
    from .history import voice_history

    operation = "get_my_voice_history_summary"
    en = language == "en"
    summary = (
        await optional_read(voice_history.saved_summary(user.username), timeout=1.0)
        if user.is_active and user.is_admin()
        else None
    )
    if summary is None:
        message = (
            "Your saved assistant history is unavailable."
            if en
            else "Twoja zapisana historia asystenta jest niedostępna."
        )
        return _reply(operation, message, {})
    count, timestamp = summary
    message = (
        f"Interactions saved in your assistant history — {count}."
        if en
        else f"Interakcje zapisane w Twojej historii asystenta — {count}."
    )
    latest = (
        datetime.fromtimestamp(timestamp, UTC).isoformat(timespec="seconds")
        if timestamp is not None
        else None
    )
    if latest:
        message += (
            f" Latest recorded time — {latest}."
            if en
            else f" Czas ostatniego zapisu — {latest}."
        )
    return _reply(
        operation, message, {"interaction_count": count, "latest_created_at": latest}
    )


async def _read_account(username: str) -> dict | None:
    from ...core.database import get_db
    from ...core.database_keys import DatabaseKeys

    read = get_db().mget_confirmed_records
    index = DatabaseKeys.username_index_key(username)
    (identifier,) = await read([index])
    if identifier is not None and (not isinstance(identifier, str) or not identifier):
        return None
    key = DatabaseKeys.user_key_by_uuid(identifier or username)
    current, row = await read([index, key])
    if (
        current != identifier
        or not isinstance(row, dict)
        or row.get("username") != username
        or (identifier is not None and row.get("uuid") != identifier)
    ):
        return None
    return row


async def account_roles_snapshot(username: str, language: str) -> ExecutionResult:
    from ...auth.constants import POLICY_ROLES_HARD_CAP
    from ...auth.models import User
    from ...auth.roles.store import normalise_slugs, role_store

    en = language == "en"
    operation = "get_account_roles"
    unavailable = (
        "Account roles are unavailable." if en else "Role konta są niedostępne."
    )
    account = await optional_read(_read_account(username), timeout=1.5)
    if account is None:
        return _reply(operation, unavailable, {})
    access = account.get("roles")
    if access is None or access == []:
        access = [account.get("role") or "user"]
    if not isinstance(access, list):
        return _reply(operation, unavailable, {})
    try:
        access = User.validate_roles(access)
    except ValueError:
        return _reply(operation, unavailable, {})

    details: dict = {"access_roles": access}
    lines = [
        f"{username}. "
        + ("Login roles" if en else "Role logowania")
        + f": {', '.join(access)}."
    ]
    saved = account.get("policy_roles")
    definitions = None
    if saved is None or isinstance(saved, list):
        slugs = normalise_slugs(saved)[:POLICY_ROLES_HARD_CAP]
        definitions = await optional_read(
            role_store.get_roles_confirmed(slugs),
            timeout=1.5,
        )
    if definitions is None:
        lines.append(
            "Household policy roles are unavailable."
            if en
            else "Role polityk domowych są niedostępne."
        )
    else:
        found = [role.name for role in definitions if role is not None]
        missing = [
            slug for slug, role in zip(slugs, definitions, strict=True) if role is None
        ]
        details.update(policy_roles=found, missing_policy_roles=missing)
        if found:
            label = (
                "Assigned household policy roles"
                if en
                else "Przypisane role polityk domowych"
            )
            lines.append(f"{label}: {', '.join(found)}.")
        else:
            lines.append(
                "The account has no defined household policy roles."
                if en
                else "Konto nie ma przypisanych zdefiniowanych ról polityk domowych."
            )
        if missing:
            label = (
                "Assignments with no current definition"
                if en
                else "Przypisania bez aktualnej definicji"
            )
            lines.append(f"{label}: {', '.join(missing)}.")
    if account.get("is_active") is False or (
        "is_active" not in account and account.get("disabled") is True
    ):
        details["is_active"] = False
        lines.append("The account is disabled." if en else "Konto jest wyłączone.")
    return _reply(operation, " ".join(lines), details)


async def account_browser_pairing_snapshot(
    username: str, language: str
) -> ExecutionResult:
    from ...browser.store import (
        browser_address_max_age_seconds,
        indexed_browser_contacts,
    )

    en = language == "en"
    operation = "get_account_browser_pairing"
    account = await optional_read(_read_account(username), timeout=0.5)
    if account is not None and not account.get(
        "is_active", not account.get("disabled")
    ):
        message = (
            f"{username}. The account is disabled. Its browsers cannot use the pairing."
            if en
            else f"{username}. Konto jest wyłączone. Sparowane przeglądarki nie mają dostępu."
        )
        return _reply(operation, message, {"account_active": False})
    contacts = (
        await optional_read(
            indexed_browser_contacts(username, str(account.get("uuid") or username)),
            timeout=1.0,
        )
        if account is not None
        else None
    )
    if contacts is None:
        message = (
            "The account's GADNET Browser pairing status is unavailable."
            if en
            else "Brak odczytu sparowanych przeglądarek GADNET Browser dla tego konta."
        )
        return _reply(operation, message, {})
    age = browser_address_max_age_seconds()
    cutoff = datetime.now(UTC) - timedelta(seconds=age)
    times = [stamp for stamp in contacts if stamp is not None]
    recent = sum(stamp >= cutoff for stamp in times)
    details: dict = {
        "account_active": True,
        "paired_browsers": len(contacts),
        "seen_recently": recent,
        "recent_window_seconds": age,
    }
    message = (
        f"{username}. Paired GADNET Browsers — {len(contacts)}. Heard from within {age} seconds — {recent}."
        if en
        else f"{username}. Sparowane przeglądarki GADNET Browser — {len(contacts)}. Kontakt w ciągu ostatnich {age} s — {recent}."
    )
    if times:
        stamp = max(times).astimezone(UTC)
        details["last_contact_at"] = stamp.isoformat()
        label = "Last recorded contact" if en else "Ostatni zarejestrowany kontakt"
        message += f" {label} — {stamp:%Y-%m-%d %H:%M:%S} UTC."
    return _reply(operation, message, details)


async def account_browser_defaults_snapshot(
    username: str, language: str
) -> ExecutionResult:
    from .role_status import _BROWSER_MODE

    en = language == "en"
    operation = "get_account_browser_defaults"
    defaults = await optional_read(
        _read_account_browser_defaults(username), timeout=1.5
    )
    if defaults is None:
        message = (
            "The account's GADNET Browser defaults are unavailable."
            if en
            else "Domyślne ustawienia GADNET Browser dla tego konta są niedostępne."
        )
        return _reply(operation, message, {})
    mode = _BROWSER_MODE[defaults.browser_mode][en]
    states = ("off", "on") if en else ("wyłączone", "włączone")
    guardian = states[defaults.guardian_ask]
    browser_only = states[defaults.browser_only_default]
    message = (
        f"{username}. GADNET Browser defaults from household roles. Mode — {mode}. "
        f"Guardian requests — {guardian}. Browser-only default for newly authorised devices — {browser_only}."
        if en
        else f"{username}. Domyślne ustawienia GADNET Browser wynikające z ról domowych. Tryb — {mode}. "
        f"Prośby do opiekuna — {guardian}. Ustawienie «tylko GADNET Browser» dla nowo autoryzowanych urządzeń — {browser_only}."
    )
    return _reply(
        operation, message, defaults.model_dump(mode="json", exclude={"session_policy"})
    )


async def _read_account_browser_defaults(username: str) -> RoleDefaults | None:
    from ...auth.constants import POLICY_ROLES_HARD_CAP
    from ...auth.roles.models import merge_role_defaults
    from ...auth.roles.store import normalise_slugs, role_store

    account = await _read_account(username)
    if account is None:
        return None
    saved = account.get("policy_roles")
    if saved is not None and not isinstance(saved, list):
        return None
    slugs = normalise_slugs(saved)
    if len(slugs) > POLICY_ROLES_HARD_CAP:
        return None
    definitions = await role_store.get_roles_confirmed(slugs)
    return merge_role_defaults(
        [role.defaults for role in definitions if role is not None]
    )


async def _read_account_browser_devtools(username: str) -> bool | None:
    from ...browser.devtools import read_enabled

    if await _read_account(username) is None:
        return None
    return await read_enabled(username)


async def account_browser_devtools_snapshot(
    username: str, language: str
) -> ExecutionResult:
    operation = "get_account_browser_devtools"
    en = language == "en"
    enabled = await optional_read(_read_account_browser_devtools(username), timeout=0.8)
    if enabled is None:
        message = (
            "The saved developer tools setting is unavailable for this account."
            if en
            else "Zapisane ustawienie narzędzi deweloperskich dla tego konta jest niedostępne."
        )
        return _reply(operation, message, {})
    state = (("niedozwolone", "dozwolone"), ("off", "on"))[en][enabled]
    message = (
        f"{username}. Saved GADNET Browser developer tools setting: {state}."
        if en
        else f"{username}. Narzędzia deweloperskie Przeglądarki GADNET w ustawieniach konta: {state}."
    )
    return _reply(operation, message, {"enabled": enabled})


_BROWSER_BLOCK_LABELS = {
    "youtube_channel": ("kanały YouTube", "YouTube channels"),
    "youtube_video": ("filmy YouTube", "YouTube videos"),
    "social_handle": ("profile społecznościowe", "social profiles"),
    "url_pattern": ("wzorce adresów URL", "URL patterns"),
    "keyword": ("słowa kluczowe", "keywords"),
    "allow_only": ("tryb „tylko dozwolone”", "allow-only rules"),
}


async def account_browser_blocks_snapshot(
    username: str, language: str, *, days: int
) -> ExecutionResult:
    en = language == "en"
    operation = "get_account_browser_blocks"
    result = await optional_read(
        _read_account_browser_blocks(username, days), timeout=1.5
    )
    if result is None:
        message = (
            "GADNET Browser block reports for this account are unavailable."
            if en
            else "Zgłoszenia blokad GADNET Browser dla tego konta są niedostępne."
        )
        return _reply(operation, message, {})
    span, counts = result
    window = (
        ("today" if en else "dzisiaj")
        if span == 1
        else (
            f"last {span} calendar days"
            if en
            else f"ostatnie {span} dni kalendarzowych"
        )
    )
    total = sum(counts.values())
    summary = (
        f"{username}. GADNET Browser reported blocks ({window}) — {total}."
        if en
        else f"{username}. Blokady zgłoszone przez GADNET Browser ({window}) — {total}."
    )
    breakdown = ", ".join(
        f"{labels[en]} — {counts[kind]}"
        for kind, labels in _BROWSER_BLOCK_LABELS.items()
        if kind in counts
    )
    if breakdown:
        summary += f" {breakdown}."
    return _reply(
        operation, summary, {"calendar_days": span, "total": total, "by_kind": counts}
    )


async def _read_account_browser_blocks(
    username: str, days: int
) -> tuple[int, dict[str, int]] | None:
    from ...browser.block_stats import counts_by_kind

    if await _read_account(username) is None:
        return None
    return await counts_by_kind(username, days)


async def account_guardian_snapshot(username: str, language: str) -> ExecutionResult:
    from ...auth.guardian import active_grant_counts, pending_request_count

    en = language == "en"
    operation = "get_account_guardian_status"
    account = await optional_read(_read_account(username), timeout=0.5)
    if account is None:
        message = (
            "The account's guardian status is unavailable."
            if en
            else "Stan próśb i wyjątków opiekuna dla tego konta jest niedostępny."
        )
        return _reply(operation, message, {})
    pending, grants = await asyncio.gather(
        optional_read(pending_request_count(username), timeout=1.0),
        optional_read(active_grant_counts(username), timeout=1.0),
    )
    lines = [f"{username}."]
    details: dict = {}
    pending_label = (
        "Pending unlock requests" if en else "Oczekujące prośby o odblokowanie"
    )
    if pending is None:
        lines.append(f"{pending_label} — {'unavailable' if en else 'brak odczytu'}.")
    else:
        lines.append(f"{pending_label} — {pending}.")
        details["pending_requests"] = pending
    grants_label = "Active guardian exceptions" if en else "Aktywne wyjątki opiekuna"
    if grants is None:
        lines.append(f"{grants_label} — {'unavailable' if en else 'brak odczytu'}.")
    else:
        domains, entries, expires = grants
        breakdown = (
            f"whole domains {domains}, individual Browser entries {entries}"
            if en
            else f"całe domeny {domains}, pojedyncze treści w GADNET Browser {entries}"
        )
        lines.append(f"{grants_label} — {breakdown}.")
        details.update(domain_grants=domains, browser_entry_grants=entries)
        if expires is not None:
            stamp = expires.astimezone(UTC)
            details["next_expiry"] = stamp.isoformat()
            label = "Next expiry" if en else "Najbliższe wygaśnięcie"
            lines.append(f"{label} — {stamp:%Y-%m-%d %H:%M:%S} UTC.")
    return _reply(operation, " ".join(lines), details)


async def account_guardian_domain_snapshot(
    username: str, language: str, *, target: str | None
) -> ExecutionResult:
    from ...auth.guardian import active_domain_grant
    from ...network.dns_filter.parsers import normalize_domain

    en = language == "en"
    operation = "get_account_guardian_domain"
    domain = normalize_domain(target) if target and "*" not in target else None
    if domain is None:
        message = "Specify one domain name." if en else "Podaj jedną nazwę domeny."
        return _reply(operation, message, {})
    account = await optional_read(_read_account(username), timeout=0.5)
    if account is None:
        message = (
            "The account's guardian exception could not be checked."
            if en
            else "Nie udało się sprawdzić wyjątku opiekuna dla tego konta."
        )
        return _reply(operation, message, {})

    async def lookup() -> tuple[tuple[str, datetime] | None]:
        return (await active_domain_grant(username, domain),)

    result = await optional_read(lookup(), timeout=1.0)
    if result is None:
        message = (
            "Guardian domain exceptions are unavailable."
            if en
            else "Wyjątki domenowe opiekuna są niedostępne."
        )
        return _reply(operation, message, {})
    match = result[0]
    details = {"domain": domain, "active": match is not None}
    if match is None:
        message = (
            f"{username}. No active guardian domain exception covers {domain}."
            if en
            else f"{username}. Brak aktywnego wyjątku domenowego opiekuna dla {domain}."
        )
    else:
        matched, expires = match
        stamp = expires.astimezone(UTC)
        details.update(matched_domain=matched, expires_at=stamp.isoformat())
        message = (
            f"{username}. The guardian exception for {matched} covers {domain} until {stamp:%Y-%m-%d %H:%M:%S} UTC."
            if en
            else f"{username}. Wyjątek opiekuna dla {matched} obejmuje {domain} do {stamp:%Y-%m-%d %H:%M:%S} UTC."
        )
    message += (
        " This describes the account's domain grant. DNS enforcement depends on the client address."
        if en
        else " To stan wyjątku domenowego konta. Stosowanie reguły DNS zależy od adresu klienta."
    )
    return _reply(operation, message, details)


def _enrolment_link_messages(links: list[dict], en: bool) -> list[str]:
    if not links:
        return [
            (
                "No pending enrolment link was found."
                if en
                else "Brak oczekującego linku rejestracyjnego."
            )
        ]
    labels = {
        "child_pairing": (
            "Rejestracja dziecka na przypisanym urządzeniu",
            "Device-bound child setup",
        ),
        "admin_issued": (
            "Link wystawiony przez administratora",
            "Administrator-issued link",
        ),
    }
    lines = []
    for link in links:
        label = labels[link["kind"]][en]
        expiry = datetime.fromisoformat(link["expires_at"]).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
        lines.append(
            f"{label} — {'recorded expiry' if en else 'zapisany termin ważności'} {expiry}."
        )
        if link["registration_in_progress"]:
            lines.append(
                "The router recorded an ongoing registration attempt."
                if en
                else "Router zarejestrował trwającą próbę rejestracji."
            )
    return lines


async def account_enrolment_snapshot(username: str, language: str) -> ExecutionResult:
    from ...auth.credentials import credential_manager
    from ...auth.services.member_enrolment import observe_member_links

    en = language == "en"
    operation = "get_account_enrolment"
    unavailable = (
        "Account status is unavailable." if en else "Stan konta jest niedostępny."
    )
    account = await optional_read(_read_account(username), timeout=1.5)
    if account is None:
        return _reply(operation, unavailable, {})
    active = account.get("is_active", not account.get("disabled"))
    identity = account.get("uuid") or username
    if type(active) is not bool or not isinstance(identity, str):
        return _reply(operation, unavailable, {})
    roles = account.get("roles") or [account.get("role") or "user"]
    if not active:
        message = "The account is disabled." if en else "Konto jest wyłączone."
        return _reply(
            operation, message, {"is_active": False, "member_enrolment": False}
        )
    if roles != ["user"]:
        message = (
            "The household registration status applies to ordinary member accounts."
            if en
            else "Ten odczyt rejestracji dotyczy zwykłych kont domowników."
        )
        return _reply(
            operation, message, {"is_active": True, "member_enrolment": False}
        )

    counts, links = await asyncio.gather(
        optional_read(
            credential_manager.count_registered_passkeys(username, identity),
            timeout=1.5,
        ),
        optional_read(observe_member_links(account), timeout=1.5),
    )
    details: dict = {"is_active": True, "member_enrolment": True}
    lines = [username + "."]
    if counts is None:
        lines.append(
            "Passkey status is unavailable."
            if en
            else "Stan klucza dostępu jest niedostępny."
        )
    else:
        enabled = counts[1] > 0
        details["has_enabled_passkey"] = enabled
        if enabled:
            lines.append(
                "The account has an enabled passkey."
                if en
                else "Konto ma włączony klucz dostępu."
            )
        else:
            lines.append(
                "The account has no enabled passkey."
                if en
                else "Konto nie ma włączonego klucza dostępu."
            )
    if links is None:
        lines.append(
            "Enrolment link status is unavailable."
            if en
            else "Stan linków rejestracyjnych jest niedostępny."
        )
    else:
        details["pending_links"] = links
        lines.extend(_enrolment_link_messages(links, en))
    return _reply(operation, " ".join(lines), details)


async def _account_portal_devices(username: str) -> list[str]:
    from ...auth.models import ActiveUserSession
    from ...auth.user_context import user_context_authenticator

    records = await user_context_authenticator.get_active_session_records(
        username=username
    )
    macs = []
    for row in records:
        if type(row.get("is_active")) is not bool or "expires_at" not in row:
            raise ValueError("Incomplete portal session state")
        session = ActiveUserSession.model_validate(row)
        if session.is_active and not session.is_expired:
            macs.append(session.device_mac)
    return macs


async def account_sessions_snapshot(username: str, language: str) -> ExecutionResult:
    from ...core.database_keys import DatabaseKeys
    from ...devices.identity import resolve_identities

    en = language == "en"
    operation = "get_account_sessions"
    if await optional_read(_read_account(username), timeout=0.5) is None:
        return _reply(
            operation,
            "Account data is unavailable." if en else "Brak danych konta.",
            {},
        )
    admin, portal = await asyncio.gather(
        optional_read(_admin_session_count(username), timeout=2.0),
        optional_read(_account_portal_devices(username), timeout=2.0),
    )
    lines = []
    details = {}
    for key, label, count in (
        (
            "admin_sessions",
            "Sesje administratora" if not en else "Admin sessions",
            admin,
        ),
        (
            "portal_sessions",
            "Sesje portalu" if not en else "Portal sessions",
            len(portal) if portal is not None else None,
        ),
    ):
        if count is None:
            lines.append(
                f"{label} — unavailable." if en else f"{label} — brak odczytu."
            )
        else:
            details[key] = count
            lines.append(f"{label} — {count}.")
    if portal:
        selected = sorted(DatabaseKeys.normalize_mac_for_key(mac) for mac in portal)[:5]
        identities = await optional_read(resolve_identities(selected), timeout=0.5)
        names = [
            identity.name
            for identity in (identities or {}).values()
            if identity.name_source
            in {"custom", "device_info_name", "hostname", "mdns"}
        ]
        if names:
            lines.append(
                f"Portal devices with a name — {', '.join(names)}."
                if en
                else f"Rozpoznane urządzenia portalu — {', '.join(names)}."
            )
            details["portal_device_names"] = names
    return _reply(operation, "\n".join(lines), details)


async def account_session_policy_snapshot(
    username: str, language: str, *, device_mac: str | None = None
) -> ExecutionResult:
    from ...auth.user_context import user_context_authenticator
    from ...scheduling.schedule_validator import ACCESS_PREVIEW_HOURS, ScheduleValidator

    en = language == "en"
    operation = "get_account_session_policy"

    async def current_policy():
        account = await _read_account(username)
        if account is None:
            return None
        policy, source = (
            await user_context_authenticator.preview_account_session_policy(
                account, device_mac=device_mac
            )
        )
        if not policy or not policy.is_active or policy.session_mode == "disabled":
            return policy, source, None, {}
        schedule = (
            policy.schedule if policy.session_mode == "per_user_with_schedule" else None
        )
        restrictions = policy.calendar_restrictions
        if schedule is None and restrictions is None:
            return policy, source, True, {}
        allowed, change = await asyncio.to_thread(
            ScheduleValidator.access_timeline, schedule, restrictions, datetime.now(UTC)
        )
        return (
            policy,
            source,
            allowed,
            {
                "schedule_timezone": schedule.timezone if schedule else "UTC",
                "schedule_lookahead_hours": ACCESS_PREVIEW_HOURS,
                "next_schedule_change_at": (
                    change.isoformat() if change is not None else None
                ),
                "schedule_allows_after_change": (
                    not allowed if change is not None else None
                ),
            },
        )

    result = await optional_read(current_policy(), timeout=2.0)
    if result is None:
        message = (
            "The account session policy is unavailable."
            if en
            else "Polityka sesji konta jest niedostępna."
        )
        return _reply(operation, message, {})
    policy, source, schedule_allowed, timeline = result
    scope_note = ""
    if device_mac is None:
        scope_note = (
            " A device-specific policy can take precedence."
            if en
            else " Polityka przypisana do urządzenia może mieć pierwszeństwo."
        )
    if policy is None or source is None:
        message = (
            "No session policy was found for this scope."
            if en
            else "Brak polityki sesji dla tego zakresu."
        )
        return _reply(operation, message + scope_note, {"source": "none"})

    label = {
        "disabled": ("uwierzytelnianie wyłączone", "authentication disabled"),
        "per_device": ("na urządzenie", "per device"),
        "per_user": ("na użytkownika", "per user"),
        "per_user_with_schedule": (
            "na użytkownika z harmonogramem",
            "per user with a schedule",
        ),
    }[policy.session_mode][en]
    origin = {
        "device": ("dla tego urządzenia", "for this device"),
        "account": ("z konta", "from the account"),
        "role": ("z roli", "from a role"),
    }[source][en]
    if not policy.is_active:
        message = (
            f"The session policy {origin} is inactive."
            if en
            else f"Polityka sesji {origin} jest nieaktywna."
        )
    else:
        timeout = (
            f"{policy.timeout_minutes} min"
            if policy.timeout_minutes
            else ("none" if en else "brak")
        )
        message = (
            f"Session policy {origin}. Mode {label}. Time limit {timeout}."
            if en
            else f"Polityka sesji {origin}. Tryb {label}. Limit czasu {timeout}."
        )
        if schedule_allowed is not None:
            schedule_note = {
                True: (
                    " Ograniczenia czasowe pozwalają teraz na rozpoczęcie sesji.",
                    " Time restrictions currently allow starting a session.",
                ),
                False: (
                    " Ograniczenia czasowe teraz blokują rozpoczęcie sesji.",
                    " Time restrictions currently prevent starting a session.",
                ),
            }[schedule_allowed][en]
            message += schedule_note
    if change_at := timeline.get("next_schedule_change_at"):
        zone = timeline["schedule_timezone"]
        effect = (
            ("pozwoli rozpocząć sesję", "allow session start")
            if timeline["schedule_allows_after_change"]
            else ("zablokuje rozpoczęcie sesji", "prevent session start")
        )
        message += (
            f" The schedule will {effect[en]} at {change_at} ({zone})."
            if en
            else f" Harmonogram {effect[en]} od {change_at} ({zone})."
        )
    elif timeline:
        message += (
            f" No change in time restrictions within the next {ACCESS_PREVIEW_HOURS} hours."
            if en
            else f" Brak zmiany ograniczeń czasowych w ciągu najbliższych {ACCESS_PREVIEW_HOURS} godzin."
        )
    return _reply(
        operation,
        message + scope_note,
        {
            "source": source,
            "is_active": policy.is_active,
            "session_mode": policy.session_mode,
            "timeout_minutes": policy.timeout_minutes,
            "require_reauthentication": policy.require_reauthentication,
            "allowed_zones": policy.allowed_zones,
            "schedule_allows_now": schedule_allowed,
            **timeline,
        },
    )


async def named_account_snapshot(username: str, language: str) -> ExecutionResult:
    from ...auth.credentials import credential_manager

    operation = "get_account_status"
    en = language == "en"
    account = await optional_read(_read_account(username))
    active = (
        account.get("is_active", not account.get("disabled"))
        if account is not None
        else None
    )
    if type(active) is not bool or account is None:
        return _reply(
            operation,
            "Account status is unavailable." if en else "Stan konta jest niedostępny.",
            {},
        )
    label = account.get("full_name") or account.get("display_name")
    name = label.strip()[:100] if isinstance(label, str) and label.strip() else username
    state = (
        ("enabled" if active else "disabled")
        if en
        else ("włączone" if active else "wyłączone")
    )
    message = f"{name}. " + (f"Account — {state}." if en else f"Konto — {state}.")
    details = {"is_active": active}
    roles = account.get("roles") or [account.get("role") or "user"]
    if active and isinstance(roles, list) and roles == ["user"]:
        identity = account.get("uuid") or username
        counts = (
            await optional_read(
                credential_manager.count_registered_passkeys(username, identity)
            )
            if isinstance(identity, str)
            else None
        )
        if counts is None:
            message += (
                " Passkey registration status is unavailable."
                if en
                else " Stan rejestracji kluczy dostępu jest niedostępny."
            )
        else:
            has_passkey = counts[1] > 0
            details["has_enabled_passkey"] = has_passkey
            message += (
                (
                    " The account has an enabled passkey."
                    if en
                    else " Konto ma włączony klucz dostępu."
                )
                if has_passkey
                else (
                    " The account has no enabled passkey."
                    if en
                    else " Konto nie ma włączonego klucza dostępu."
                )
            )
    return _reply(operation, message, details)
