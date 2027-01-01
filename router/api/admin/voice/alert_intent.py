import re
from functools import lru_cache
from gettext import NullTranslations

from ...infrastructure.notifications.alert_catalog import ALERTS
from .inventory_index import normalized

FAILED_SSH_SIGN_IN = "ssh_login_failures"
_ALIASES = {
    "ssh_login": (
        "logowanie przez ssh",
        "logowaniu ssh",
        "ssh login",
        "successful ssh login",
    ),
    FAILED_SSH_SIGN_IN: (
        "nieudane logowanie ssh",
        "nieudanym logowaniu ssh",
        "bledne logowanie ssh",
        "nieudanym logowaniu przez ssh",
        "failed ssh sign in",
        "failed ssh sign ins",
        "failed ssh login",
        "ssh login failures",
        "failed ssh logins",
    ),
    "admin_auth_failure": ("nieudanym logowaniu administratora", "failed admin login"),
    "new_device": ("nowe urzadzenie", "nowym urzadzeniu", "new device"),
    "update_available": (
        "aktualizacja",
        "aktualizacji",
        "nowa aktualizacja",
        "nowej aktualizacji",
        "available update",
    ),
    "backup_health": (
        "nieudana kopia zapasowa",
        "nieudanej kopii zapasowej",
        "backup failure",
        "failed backup",
    ),
    "arp_spoofing": ("podszywaniu arp", "arp spoofing detected"),
    "emergency_recovery": ("odzyskiwaniu awaryjnym",),
}
_QUESTION = re.compile(
    r"(?:pokaz|sprawdz|podaj) (?:poziom |ustawienia |stan )?(?:alertu|powiadomienia|alert|powiadomienie) (?:o |dla )?(.+)"
    r"|czy (?:dostane|otrzymam|dostaje) (?:alert|powiadomienie) (?:o|przy|po) (.+)"
    r"|czy (?:alert|powiadomienie) (?:o |dla )?(.+?) (?:jest )?(?:wlaczon[ey]|wyciszon[ey]|wylaczon[ey])"
    r"|(?:show|check) (?:the )?(?:alert|notification) (?:level |setting |status )?(?:for |about )?(.+)"
    r"|is (?:the )?(?:alert|notification) (?:for |about )?(.+) (?:enabled|on|off|muted)"
    r"|(?:will i|do i) (?:get|receive) (?:an? )?(?:alert|notification) (?:for |about )?(.+)"
    r"|is (?:the )?(.+) (?:alert|notification) (?:enabled|on|off|muted)"
)


@lru_cache(maxsize=4)
def _alert_names(translator: NullTranslations) -> dict[str, set[str]]:
    names: dict[str, set[str]] = {}
    for alert in ALERTS:
        for label in (alert.id, alert.label, translator.gettext(alert.label)):
            names.setdefault(normalized(label), set()).add(alert.id)
    for alert, aliases in _ALIASES.items():
        for alias in aliases:
            names.setdefault(normalized(alias), set()).add(alert)
    return names


def alert_target(text: str) -> str | None:
    match = _QUESTION.fullmatch(text)
    if match is None:
        return None
    from ...i18n import get_translator

    name = next(group for group in match.groups() if group is not None)
    matches = _alert_names(get_translator("pl")).get(name)
    return next(iter(matches)) if matches and len(matches) == 1 else None
