#!/usr/bin/env python3

from __future__ import annotations

import re
from typing import Any

from .grammar import ParsedVoiceCommand, VoiceAction


def inflect_device_accusative(device_name: str) -> str:
    if not device_name:
        return "urządzenie"

    name = device_name.strip()
    low = name.lower()

    if "konsola xbox" in low or low in ("konsola", "konsolka"):
        return "konsolę"
    if low in ("xbox", "iksbox"):
        return "Iksboksa"
    if low in ("drukarka", "drukarka sieciowa"):
        return "drukarkę"
    if low in ("kamera", "kamera ip"):
        return "kamerę"
    if low in ("playstation", "ps5", "ps4"):
        return "PlayStation"
    if low in ("laptop", "notebook"):
        return "laptopa"
    if low in ("tablet", "ipad"):
        return "tablet"
    if low in ("smartfon", "telefon"):
        return "telefon"
    if low in ("telewizor", "tv"):
        return "telewizor"
    if low in ("komputer", "pc"):
        return "komputer"

    if low.endswith("a") and not low.endswith("ia"):
        return name[:-1] + "ę"
    if low.endswith("ia"):
        return name[:-2] + "ię"

    if low.endswith(("ek", "ik", "yk")):
        return name + "a"

    return name


def _clean_person_name(name: str) -> str:
    if not name:
        return ""
    cleaned = re.sub(r"\(.*?\)", "", name).strip()
    parts = cleaned.split()
    if parts:
        return parts[0]
    return cleaned


def inflect_name_genitive(name: str) -> str:
    raw = _clean_person_name(name)
    if not raw:
        return "użytkownika"

    low = raw.lower()

    if low in ("mlody", "młody"):
        return "młodego"
    if low in ("mama", "matka"):
        return "mamy"
    if low in ("tata", "ojciec"):
        return "taty"
    if low in ("maciek", "maciej"):
        return "Maćka"
    if low in ("tomek", "tomasz"):
        return "Tomka"
    if low in ("bartek", "bartosz"):
        return "Bartka"
    if low in ("kasia", "katarzyna"):
        return "Kasi"
    if low in ("ania", "anna"):
        return "Ani"
    if low in ("basia", "barbara"):
        return "Basi"
    if low in ("gosia", "małgorzata", "malgorzata"):
        return "Gosi"
    if low in ("zosia", "zofia"):
        return "Zosi"
    if low in ("ola", "aleksandra"):
        return "Oli"
    if low in ("marta", "agata"):
        return raw[:-1] + "y"
    if low in ("piotrek", "piotr"):
        return "Piotrka" if "ek" in low else "Piotra"
    if low in ("pawel", "paweł"):
        return "Pawła"
    if low in ("michal", "michał"):
        return "Michała"
    if low in ("krzysiek", "krzysztof"):
        return "Krzyśka" if "ek" in low else "Krzysztofa"

    if low.endswith("ek"):
        return raw[:-2] + "ka"
    if low.endswith("ia"):
        return raw[:-1]
    if low.endswith("a"):
        return raw[:-1] + "y"
    if low.endswith(
        ("r", "l", "ł", "m", "n", "d", "t", "b", "p", "g", "k", "sz", "cz")
    ):
        return raw + "a"

    return raw


def inflect_name_dative(name: str) -> str:
    raw = _clean_person_name(name)
    if not raw:
        return "użytkownikowi"

    low = raw.lower()

    if low.endswith(("owi", "emu")):
        return raw.capitalize()

    if low in ("mlody", "młody"):
        return "młodemu"
    if low in ("maciek", "maciej"):
        return "Maćkowi"
    if low in ("tomek", "tomasz"):
        return "Tomkowi"
    if low in ("bartek", "bartosz"):
        return "Bartkowi"
    if low in ("kasia", "katarzyna"):
        return "Kasi"
    if low in ("ania", "anna"):
        return "Ani"
    if low in ("basia", "barbara"):
        return "Basi"
    if low in ("zosia", "zofia"):
        return "Zosi"
    if low in ("ola", "aleksandra"):
        return "Oli"
    if low in ("marta",):
        return "Marcie"
    if low in ("piotr", "piotrek"):
        return "Piotrowi"
    if low in ("pawel", "paweł"):
        return "Pawłowi"
    if low in ("michal", "michał"):
        return "Michałowi"

    if low.endswith("ek"):
        return raw[:-2] + "kowi"
    if low.endswith("ia"):
        return raw[:-1]
    if low.endswith("a"):
        return raw[:-1] + "ie"

    return raw + "owi"


def format_duration_natural(minutes: int | None) -> str:
    if not minutes or minutes <= 0:
        return ""
    if minutes == 15:
        return "na kwadrans"
    if minutes == 30:
        return "na pół godziny"
    if minutes == 45:
        return "na 45 minut"
    if minutes == 60:
        return "na godzinę"
    if minutes == 90:
        return "na półtorej godziny"
    if minutes == 120:
        return "na dwie godziny"
    if minutes == 180:
        return "na trzy godziny"
    if minutes == 240:
        return "na cztery godziny"

    tens = minutes % 100
    units = minutes % 10
    if 11 <= tens <= 14:
        return f"na {minutes} minut"
    if units in (2, 3, 4):
        return f"na {minutes} minuty"
    return f"na {minutes} minut"


def format_category_speech(category: str | None) -> str:
    if not category:
        return "wybraną usługę"
    low = category.lower().strip()
    if low in ("youtube", "jutjub", "jutub"):
        return "Jutuba"
    if low in ("tiktok",):
        return "TikToka"
    if low in ("facebook",):
        return "Facebooka"
    if low in ("instagram",):
        return "Instagrama"
    if low in ("netflix",):
        return "Netfliksa"
    if low in ("spotify",):
        return "Spotifaj"
    if low in ("social_media", "social", "spolecznosciowe"):
        return "media społecznościowe"
    if low in ("gaming", "gry"):
        return "gry sieciowe"
    if low in ("adult", "dorosli"):
        return "treści dla dorosłych"
    return category


def format_zone_speech(zone: str | None) -> str:
    if not zone:
        return "strefy izolacji"
    low = zone.lower().strip()
    if low in ("isolation", "izolacja", "kwarantanna"):
        return "strefy kwarantanny"
    if low in ("iot", "smart"):
        return "strefy urządzeń inteligentnych"
    if low in ("guest", "goscie", "goscinna"):
        return "strefy dla gości"
    if low in ("lan", "domowa", "zaufana"):
        return "strefy domowej"
    return f"strefy {zone}"


class VoiceNLG:

    def generate(
        self,
        cmd: ParsedVoiceCommand,
        matched_device: dict[str, Any] | None = None,
        matched_user: dict[str, Any] | None = None,
        assistant_gender: str = "female",
    ) -> str:
        dur = format_duration_natural(cmd.duration_minutes)
        dur_str = f" {dur}" if dur else ""

        is_fem = assistant_gender == "female"
        v_block = "Zablokowałam" if is_fem else "Zablokowałem"
        v_unblock = "Odblokowałam" if is_fem else "Odblokowałem"
        v_cut = "Odcięłam" if is_fem else "Odciąłem"
        v_restore = "Przywróciłam" if is_fem else "Przywróciłem"
        v_move = "Przeniosłam" if is_fem else "Przeniosłem"
        v_enable = "Włączyłam" if is_fem else "Włączyłem"

        device_name = ""
        owner_name = ""

        if matched_device:
            device_name = matched_device.get("name") or cmd.target or "urządzenie"
            owner_name = matched_device.get("owner") or ""
        elif cmd.target:
            device_name = cmd.target

        user_name = ""
        if matched_user:
            user_name = (
                matched_user.get("full_name")
                or matched_user.get("username")
                or cmd.target
                or ""
            )
        elif cmd.target:
            user_name = cmd.target

        match cmd.action:
            case VoiceAction.BLOCK_DEVICE | VoiceAction.UNBLOCK_DEVICE:
                dev_acc = inflect_device_accusative(device_name)
                owner = (
                    f" {inflect_name_genitive(owner_name)}"
                    if owner_name and owner_name.lower() not in dev_acc.lower()
                    else ""
                )
                if cmd.action == VoiceAction.BLOCK_DEVICE:
                    return f"{v_block} {dev_acc}{owner}{dur_str}."
                return f"{v_unblock} {dev_acc}{owner}."

            case VoiceAction.BLOCK_USER:
                name_gen = inflect_name_genitive(user_name)
                return f"{v_block} konto {name_gen}."

            case VoiceAction.UNBLOCK_USER:
                name_gen = inflect_name_genitive(user_name)
                return f"Konto {name_gen} zostało pomyślnie odblokowane."

            case VoiceAction.BLOCK_DNS_CATEGORY | VoiceAction.UNBLOCK_DNS_CATEGORY:
                cat_speech = format_category_speech(cmd.category)
                recipient = f" {inflect_name_dative(user_name)}" if user_name else ""
                if cmd.action == VoiceAction.BLOCK_DNS_CATEGORY:
                    return f"{v_block} {cat_speech}{recipient}{dur_str}."
                return f"{v_unblock} {cat_speech}{recipient}."

            case VoiceAction.PAUSE_INTERNET:
                if user_name:
                    name_dat = inflect_name_dative(user_name)
                    return f"{v_cut} dostęp do Internetu {name_dat}{dur_str}."
                return f"Dostęp do Internetu został wstrzymany{dur_str}."

            case VoiceAction.RESUME_INTERNET:
                if user_name:
                    name_dat = inflect_name_dative(user_name)
                    return f"{v_restore} dostęp do Internetu {name_dat}."
                return f"{v_restore} pełny dostęp do Internetu."

            case VoiceAction.MOVE_DEVICE_ZONE:
                dev_acc = inflect_device_accusative(device_name)
                zone_str = format_zone_speech(cmd.zone)
                return f"{v_move} {dev_acc} do {zone_str}."

            case VoiceAction.SET_POLICY_PROFILE:
                return f"{v_enable} pełny profil ochrony sieci domowej."

            case VoiceAction.GET_STATUS:
                return "Wszystkie usługi sieciowe działają prawidłowo, brak aktywnych zagrożeń."

            case _:
                return "Polecenie zostało pomyślnie zrealizowane."


voice_nlg = VoiceNLG()
