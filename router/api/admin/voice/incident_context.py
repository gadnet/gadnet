import re
from dataclasses import dataclass
from typing import Literal

from . import knowledge, panel_guide
from .dispatcher import ExecutionResult
from .inventory_index import normalized
from .security_status import _ALERT_SEVERITY

_CONTEXT_TTL_SECONDS = 300
_FOLLOWUP = re.compile(
    r"(?:a )?czy (?:to (?:wlamanie|atak|incydent(?: bezpieczenstwa)?)|to oznacza wlamanie)"
    r"|czy to znaczy ze ktos sie wlamal"
    r"|(?:so )?(?:is|was) (?:this|that|it) (?:a |an )?(?:hack|attack|(?:security )?incident)"
    r"|does (?:this|that|it) mean (?:i was hacked|someone broke in|a compromise)"
)
_SIGN_IN = {
    True: (
        "Poprzedni odczyt zawierał nieudane próby logowania.",
        "The previous read found failed sign-ins.",
    ),
    False: (
        "W poprzednim odczycie nie znaleziono nieudanych logowań.",
        "The previous read found no failed sign-ins.",
    ),
    None: (
        "Poprzedni odczyt audytu logowań był niedostępny.",
        "The previous sign-in audit read was unavailable.",
    ),
}
_ANOMALY = {
    True: (
        "W poprzednim odczycie znaleziono otwarty alert anomalii.",
        "The previous read found an open anomaly alert.",
    ),
    False: (
        "W poprzednim odczycie nie znaleziono otwartego alertu.",
        "The previous read found no open anomaly alert.",
    ),
    None: (
        "Poprzedni odczyt alertów anomalii był niedostępny.",
        "The previous anomaly alert read was unavailable.",
    ),
}
_SSH_SIGN_IN = {
    True: (
        "Poprzedni odczyt zawierał nieudane próby logowania SSH.",
        "The previous read found failed SSH sign-ins.",
    ),
    False: (
        "W poprzednim odczycie nie znaleziono zapisanych nieudanych logowań SSH.",
        "The previous read found no recorded failed SSH sign-ins.",
    ),
    None: (
        "Poprzedni odczyt audytu logowań SSH był niedostępny.",
        "The previous SSH sign-in audit read was unavailable.",
    ),
}
_CERTIFICATE_PIN = {
    True: (
        "W poprzednim odczycie znaleziono odrzucenia PIN-u certyfikatu.",
        "The previous read found certificate PIN rejections.",
    ),
    False: (
        "W poprzednim odczycie nie znaleziono odrzuceń PIN-u certyfikatu.",
        "The previous read found no recorded certificate PIN rejections.",
    ),
    None: (
        "Poprzedni odczyt audytu PIN-u certyfikatu był niedostępny.",
        "The previous certificate PIN audit read was unavailable.",
    ),
}
_IncidentSource = Literal[
    "sign_in",
    "ssh_sign_in",
    "certificate_pin",
    "anomaly",
    "anomaly_count",
    "security_anomaly_count",
]
_COUNT_SOURCES: dict[str, tuple[_IncidentSource, str]] = {
    "get_sign_in_audit": ("sign_in", "failed"),
    "get_ssh_sign_in_audit": ("ssh_sign_in", "failed"),
    "get_certificate_pin_audit": ("certificate_pin", "rejected"),
    "get_anomaly_alerts": ("anomaly_count", "active_alerts"),
    "get_security_anomaly_alerts": ("security_anomaly_count", "active_security_alerts"),
}
_ANOMALY_COUNT_SOURCES = {"anomaly_count", "security_anomaly_count"}


@dataclass(frozen=True)
class IncidentObservation:
    source: _IncidentSource
    found: bool | None
    partial: bool
    observed_at: float
    count: int | None = None
    severity: str | None = None


def observation(result: ExecutionResult, now: float) -> IncidentObservation | None:
    data = result.details
    partial = data.get("observation_complete") is False
    if read := _COUNT_SOURCES.get(result.action):
        source, key = read
        value = data.get(key)
        count = value if result.success and type(value) is int and value >= 0 else None
        severity = data.get("severity")
        level = (
            severity
            if isinstance(severity, str) and severity in _ALERT_SEVERITY
            else None
        )
        return IncidentObservation(
            source, count > 0 if count is not None else None, partial, now, count, level
        )
    if result.action == "get_latest_anomaly_alert":
        alert = data.get("alert")
        found = None
        if (
            result.success
            and "alert" in data
            and (alert is None or isinstance(alert, dict))
        ):
            found = alert is not None
        return IncidentObservation("anomaly", found, partial, now)
    return None


def _anomaly_count_finding(previous: IncidentObservation, en: bool) -> str:
    if previous.source == "security_anomaly_count":
        scope = (
            "open security anomaly alerts"
            if en
            else "otwartych alertów bezpieczeństwa z detektora anomalii"
        )
    else:
        scope = "open anomaly alerts" if en else "otwartych alertów anomalii"
    if previous.count is None:
        return (
            f"The previous count of {scope} was unavailable."
            if en
            else f"Poprzedni odczyt liczby {scope} był niedostępny."
        )
    level = _ALERT_SEVERITY[previous.severity][en] if previous.severity else ""
    if en:
        qualifier = f" at {level} severity" if level else ""
        return f"The previous count of {scope}{qualifier} was {previous.count}."
    qualifier = f" o ważności „{level}”" if level else ""
    return f"Poprzedni odczyt liczby {scope}{qualifier} dał wynik {previous.count}."


def answer(
    prompt: str, language: str, previous: IncidentObservation | None, now: float
) -> dict | None:
    if not _FOLLOWUP.fullmatch(normalized(prompt)):
        return None
    en = language == "en"
    if previous is None or now - previous.observed_at >= _CONTEXT_TTL_SECONDS:
        message = (
            "Which result do you mean? Ask about open alerts or recent failed sign-ins."
            if en
            else "O który wynik chodzi? Zapytaj o otwarte alerty albo o ostatnie nieudane logowania."
        )
        return {"success": False, "message": message, "needs_clarification": True}

    if previous.source == "certificate_pin":
        finding = _CERTIFICATE_PIN[previous.found][en]
        topic = "ocena podejrzanego logowania"
        next_check = (
            "Compare the rejection time with any successful sign-in you do not recognize in the Audit log."
            if en
            else "W Dzienniku audytu porównaj czas odrzucenia z udanymi logowaniami, których nie rozpoznajesz."
        )
    elif previous.source in {"sign_in", "ssh_sign_in"}:
        findings = _SSH_SIGN_IN if previous.source == "ssh_sign_in" else _SIGN_IN
        finding = findings[previous.found][en]
        topic = "ocena podejrzanego logowania"
        next_check = (
            "Check the times, devices and any successful sign-ins you do not recognize in the Audit log."
            if en
            else "W Dzienniku audytu sprawdź czas, urządzenia i ewentualne udane logowania, których nie rozpoznajesz."
        )
    else:
        finding = (
            _anomaly_count_finding(previous, en)
            if previous.source in _ANOMALY_COUNT_SOURCES
            else _ANOMALY[previous.found][en]
        )
        topic = "weryfikacja alertu bezpieczeństwa"
        if previous.found:
            next_check = (
                "Open Active alerts and compare the event time with device logs and expected activity."
                if en
                else "Otwórz Aktywne zdarzenia i porównaj czas alertu z dziennikiem urządzenia oraz planowaną aktywnością."
            )
        else:
            next_check = (
                "Review Active alerts and check the Audit log for unfamiliar activity."
                if en
                else "Sprawdź Aktywne zdarzenia i poszukaj w Dzienniku audytu aktywności, której nie rozpoznajesz."
            )
    lines = [finding]
    if previous.partial:
        lines.append("That read was partial." if en else "Ten odczyt był częściowy.")
    lines.append(
        "A compromise remains unconfirmed."
        if en
        else "Włamanie pozostaje niepotwierdzone."
    )
    lines.append(next_check)
    guide = knowledge.answer(topic, language)
    details = dict(guide["details"]) if guide else {}
    if previous.source == "anomaly" or previous.source in _ANOMALY_COUNT_SOURCES:
        if destination := panel_guide.answer("Open section Active alerts", language):
            details.update(destination["details"])
    return {
        "success": True,
        "message": " ".join(lines),
        "details": details,
    }
