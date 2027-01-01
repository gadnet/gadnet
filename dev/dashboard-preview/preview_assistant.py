from __future__ import annotations

import re
import secrets
import threading
import unicodedata
import uuid
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from preview_state import LocalPreviewStore

MAX_PROMPT_LENGTH = 500
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,64}$")


def _fold(text: str) -> str:
    text = text.replace("ł", "l").replace("Ł", "L")
    norm = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in norm if not unicodedata.combining(ch)).strip()


def _reply(message: str, **extra: Any) -> dict[str, Any]:
    return {
        "success": extra.pop("success", True),
        "message": message,
        "voice_feedback": False,
        "speech_text": message,
        **extra,
    }


class PreviewAssistant:
    def __init__(self, store: LocalPreviewStore) -> None:
        self.store = store
        self._pending: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _conversation(body: dict[str, Any]) -> str:
        try:
            return str(uuid.UUID(str(body.get("conversation_id") or "")))
        except ValueError as exc:
            raise ValueError("conversation_id must be a UUID") from exc

    def _find_device(self, query: str) -> dict[str, Any] | None:
        wanted = _fold(query)
        devices = self.store.get_devices().get("devices", [])
        for dev in devices:
            if _fold(dev.get("name") or "") == wanted:
                return dev
        for dev in devices:
            if wanted and wanted in _fold(dev.get("name") or ""):
                return dev
        return None

    def plan(self, body: dict[str, Any]) -> dict[str, Any]:
        conversation = self._conversation(body)
        prompt = str(body.get("prompt") or "").strip()
        if not prompt or len(prompt) > MAX_PROMPT_LENGTH:
            raise ValueError(f"prompt must be 1-{MAX_PROMPT_LENGTH} characters")
        english = body.get("language") == "en"
        text = _fold(prompt)

        action = re.match(r"^(zablokuj|odblokuj|block|unblock)\s+(.+)$", text)
        if action:
            block = action.group(1) in {"zablokuj", "block"}
            dev = self._find_device(action.group(2))
            if not dev:
                return _reply(
                    (
                        "I can't find that device. Use its name from the device list."
                        if english
                        else "Nie znajduję takiego urządzenia. Podaj nazwę z listy urządzeń."
                    ),
                    success=False,
                    needs_clarification=True,
                )
            token = secrets.token_urlsafe(24)
            with self._lock:
                self._pending[token] = {
                    "conversation": conversation,
                    "mac": dev["mac_address"],
                    "block": block,
                    "name": dev.get("name") or dev["mac_address"],
                }
            name = dev.get("name") or dev["mac_address"]
            if english:
                message = f"{'Block' if block else 'Unblock'} {name}?"
                steps = [
                    f"{'Cut' if block else 'Restore'} internet and home network access for {name} ({dev.get('ip_address') or '-'})",
                    "The change appears in the activity history",
                ]
            else:
                message = f"{'Zablokować' if block else 'Odblokować'} {name}?"
                steps = [
                    f"{'Odetnę' if block else 'Przywrócę'} {name} ({dev.get('ip_address') or '-'}) dostęp do internetu i sieci domowej",
                    "Zmiana pojawi się w historii zdarzeń",
                ]
            return _reply(
                message,
                requires_confirmation=True,
                confirmation_token=token,
                steps=steps,
            )

        dashboard = self.store.get_dashboard()
        if re.search(r"\b(stan|status|dziala|internet|awari)", text):
            checks = (dashboard.get("health_checks") or {}).get("checks") or {}
            sick = [
                k for k, v in checks.items() if (v or {}).get("status") != "healthy"
            ]
            online = (dashboard.get("internet_connectivity") or {}).get(
                "status"
            ) != "offline"
            if english:
                msg = "The internet works." if online else "The internet is down."
                msg += (
                    f" {len(sick)} router service(s) need a look."
                    if sick
                    else " All router services work."
                )
            else:
                msg = "Internet działa." if online else "Nie ma internetu."
                msg += (
                    f" {len(sick)} usługi routera wymagają sprawdzenia, szczegóły są w Statystykach."
                    if sick
                    else " Wszystkie usługi routera działają."
                )
            return _reply(msg)

        if re.search(r"\b(ile|urzadzen|devices?|online|w sieci)", text):
            devices = self.store.get_devices().get("devices", [])
            online = [d for d in devices if d.get("online") and not d.get("blocked")]
            names = ", ".join(d.get("name") or d["mac_address"] for d in online[:4])
            return _reply(
                f"{len(online)} devices are online, e.g. {names}."
                if english
                else f"W sieci jest teraz {len(online)} urządzeń, m.in. {names}."
            )

        if re.search(r"\b(zablokowa|blokad|blocked|ciekawost|fact)", text):
            dns = dashboard.get("dns_summary") or {}
            top = (dns.get("top_blocked") or [{}])[0]
            return _reply(
                f"I stopped {dns.get('blocked_24h', 0)} connections today; {top.get('domain', '-')} tried most."
                if english
                else f"Dziś zatrzymałem {dns.get('blocked_24h', 0)} połączeń. Najczęściej próbowała {top.get('domain', '-')}."
            )

        return _reply(
            (
                "This local preview has no language model; on the router the assistant answers freely. "
                "Try: 'network status', 'how many devices are online', 'block Kamera Parking'."
                if english
                else "W lokalnym podglądzie nie ma modelu językowego, na routerze odpowie asystent. "
                "Spróbuj: „jaki jest stan sieci”, „ile urządzeń jest w sieci”, „zablokuj Kamera Parking”."
            ),
            success=False,
            needs_clarification=True,
        )

    def _take(self, body: dict[str, Any]) -> dict[str, Any]:
        conversation = self._conversation(body)
        token = str(body.get("confirmation_token") or "")
        if not _TOKEN_RE.match(token):
            raise ValueError("Invalid confirmation token")
        with self._lock:
            pending = self._pending.get(token)
            if not pending or pending["conversation"] != conversation:
                raise LookupError("Confirmation expired")
            del self._pending[token]
        return pending

    def confirm(self, body: dict[str, Any]) -> dict[str, Any]:
        pending = self._take(body)
        english = body.get("language") == "en"
        self.store.block_device(pending["mac"], blocked=pending["block"])
        verb_pl = "Zablokowałem" if pending["block"] else "Odblokowałem"
        verb_en = "Blocked" if pending["block"] else "Unblocked"
        return _reply(
            f"{verb_en} {pending['name']}."
            if english
            else f"{verb_pl} {pending['name']}."
        )

    def cancel(self, body: dict[str, Any]) -> dict[str, Any]:
        self._take(body)
        return {"success": True}
