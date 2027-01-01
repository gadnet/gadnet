#!/usr/bin/env python3

import hashlib
import io
import json
import os
import tarfile
from pathlib import Path

from api.project_paths import PROJECT_ROOT

from ...infrastructure.logging.logger_factory import get_module_logger
from .parsers import normalize_domain

_UT1_MEMBER_SIZE_CAP = 50 * 1024 * 1024

_UT1_HASH_FILE = Path("/etc/gadnet/dns/ut1_archive_hashes.json")
_UT1_HASH_FILE_DEV = PROJECT_ROOT / "config" / "dns" / "ut1_archive_hashes.json"

_ENFORCE_SHA256 = os.getenv("GADNET_UT1_ENFORCE_SHA256", "1") == "1"


def _load_hash_pins() -> dict[str, str]:
    for candidate in (_UT1_HASH_FILE, _UT1_HASH_FILE_DEV):
        try:
            if candidate.exists():
                return json.loads(candidate.read_text(encoding="utf-8"))
        except Exception:
            continue
    return {}


def verify_ut1_archive_hash(content: bytes, source_url: str) -> bool:
    logger = get_module_logger(__name__)
    pins = _load_hash_pins()
    if not pins:
        if _ENFORCE_SHA256:
            raise ValueError(
                "F16.H3: GADNET_UT1_ENFORCE_SHA256=1 but no hash pins "
                f"configured at {_UT1_HASH_FILE}"
            )
        logger.warning(
            "F16.H3: no UT1 archive hash pins loaded; archive integrity "
            "not verified. Populate %s after PGP-verifying upstream.",
            _UT1_HASH_FILE,
        )
        return True

    expected = pins.get(source_url)
    if not expected:
        if _ENFORCE_SHA256:
            raise ValueError(
                f"F16.H3: no SHA-256 pin for {source_url} (enforcement on)"
            )
        logger.warning(
            "F16.H3: no SHA-256 pin for %s; integrity check skipped",
            source_url,
        )
        return True

    actual = hashlib.sha256(content).hexdigest().lower()
    if actual != expected.lower():
        msg = (
            f"F16.H3: UT1 archive SHA-256 mismatch for {source_url} "
            f"(expected {expected[:16]}…, got {actual[:16]}…) — possible "
            "MITM or upstream tamper"
        )
        if _ENFORCE_SHA256:
            raise ValueError(msg)
        logger.error(msg)
        return False
    logger.info("F16.H3: UT1 archive %s SHA-256 verified", source_url)
    return True


UT1_CATEGORY_MAPPING = {
    "malware": "malware",
    "phishing": "phishing",
    "cryptojacking": "cryptojacking",
    "adult": "adult",
    "porn": "adult",
    "gambling": "gambling",
    "drugs": "drugs",
    "drogue": "drugs",
    "violence": "violence",
    "agressif": "violence",
    "armes": "weapons",
    "weapons": "weapons",
    "dangerous_material": "weapons",
    "dating": "dating",
    "rencontres": "dating",
    "social_networks": "social_networks",
    "reseaux_sociaux": "social_networks",
    "socialnetworks": "social_networks",
    "streaming": "streaming",
    "games": "games",
    "jeux": "games",
    "shopping": "shopping",
    "achats": "shopping",
    "news": "news",
    "presse": "news",
    "advertising": "advertising",
    "publicite": "advertising",
    "ads": "advertising",
    "tracker": "tracker",
    "trackers": "tracker",
    "audio-video": "audio_video",
    "audiovideo": "audio_video",
    "forums": "forums",
    "webmail": "webmail",
    "chat": "chat",
    "vpn": "vpn",
    "mixed_adult": "mixed_adult",
    "warez": "warez",
    "bittorrent": "p2p",
    "torrent": "p2p",
    "p2p": "p2p",
    "ddos": "hacking",
    "hacking": "hacking",
    "remote-access": "hacking",
    "redirect": "redirect",
    "redirector": "redirect",
    "bitcoin": "cryptojacking",
    "financial": "gambling",
    "bank": "phishing",
}


def parse_ut1_archive(
    content: bytes,
    target_categories: set[str] | None = None,
    max_domains_per_category: int = 500000,
) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    logger = get_module_logger(__name__)

    try:
        with tarfile.open(fileobj=io.BytesIO(content), mode="r|gz") as tar:
            for member in tar:
                if not member.isfile():
                    continue

                if member.size > _UT1_MEMBER_SIZE_CAP:
                    logger.error(
                        "F16.H3: UT1 member %s declares %d bytes > cap %d — "
                        "refusing to extract (decompression-bomb protection)",
                        member.name,
                        member.size,
                        _UT1_MEMBER_SIZE_CAP,
                    )
                    continue

                if (
                    member.issym()
                    or member.islnk()
                    or member.name.startswith("/")
                    or ".." in Path(member.name).parts
                ):
                    logger.warning(
                        "F16.H3: rejected suspicious tar member: %s", member.name
                    )
                    continue

                path = Path(member.name)

                if path.name != "domains":
                    continue

                parts = path.parts
                if len(parts) < 2:
                    continue

                category_name = parts[-2].lower()

                mapped_category = UT1_CATEGORY_MAPPING.get(category_name, category_name)

                if (
                    target_categories
                    and category_name not in target_categories
                    and mapped_category not in target_categories
                ):
                    continue

                logger.debug(
                    f"Extracting category '{category_name}' -> '{mapped_category}'"
                )

                try:
                    f = tar.extractfile(member)
                    if f is None:
                        continue

                    with f:
                        content_text = f.read().decode("utf-8", errors="ignore")
                    domains = parse_ut1_domains(content_text, max_domains_per_category)

                    if domains:
                        if mapped_category in result:
                            existing = set(result[mapped_category])
                            existing.update(domains)
                            result[mapped_category] = list(existing)[
                                :max_domains_per_category
                            ]
                        else:
                            result[mapped_category] = domains

                        logger.info(
                            f"Parsed {len(domains)} domains from UT1 category '{category_name}'"
                        )

                except Exception as e:
                    logger.warning(f"Failed to extract {member.name}: {e}")
                    continue

    except tarfile.TarError as e:
        logger.error(f"Failed to open UT1 archive: {e}")
        raise ValueError(f"Invalid UT1 tar.gz archive: {e}")

    return result


def parse_ut1_domains(content: str, max_domains: int = 500000) -> list[str]:
    domains: set[str] = set()
    logger = get_module_logger(__name__)

    for line in content.splitlines():
        if len(domains) >= max_domains:
            logger.warning(f"Reached max domains limit ({max_domains})")
            break

        line = line.strip()

        if not line or line.startswith("#"):
            continue

        if "#" in line:
            line = line.split("#")[0].strip()

        domain = normalize_domain(line)
        if domain:
            domains.add(domain)

    return list(domains)


def parse_ut1_single_category(
    content: bytes, category_name: str, max_domains: int = 500000
) -> list[str]:
    logger = get_module_logger(__name__)
    domains: set[str] = set()

    try:
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue

                path = Path(member.name)

                if path.name != "domains":
                    continue

                try:
                    f = tar.extractfile(member)
                    if f is None:
                        continue

                    content_text = f.read().decode("utf-8", errors="ignore")
                    parsed = parse_ut1_domains(content_text, max_domains)
                    domains.update(parsed)

                    logger.info(
                        f"Parsed {len(parsed)} domains from UT1 single category '{category_name}'"
                    )

                except Exception as e:
                    logger.warning(f"Failed to extract {member.name}: {e}")
                    continue

    except tarfile.TarError as e:
        logger.error(f"Failed to open UT1 archive: {e}")
        raise ValueError(f"Invalid UT1 tar.gz archive: {e}")

    return list(domains)[:max_domains]


def get_ut1_category_urls() -> dict[str, str]:
    base_url = "https://dsi.ut-capitole.fr/blacklists/download"

    categories = [
        "adult",
        "agressif",
        "arjel",
        "audio-video",
        "bank",
        "bitcoin",
        "blog",
        "celebrity",
        "chat",
        "child",
        "cleaning",
        "cooking",
        "cryptojacking",
        "dangerous_material",
        "dating",
        "ddos",
        "dialer",
        "drogue",
        "educational_games",
        "filehosting",
        "financial",
        "forums",
        "gambling",
        "games",
        "hacking",
        "jobsearch",
        "lingerie",
        "liste_bu",
        "malware",
        "manga",
        "marketingware",
        "mixed_adult",
        "mobile-phone",
        "music",
        "news",
        "phishing",
        "press",
        "publicite",
        "radio",
        "reaffected",
        "redirector",
        "remote-access",
        "sect",
        "shopping",
        "shortener",
        "social_networks",
        "sports",
        "stalkerware",
        "strict_redirector",
        "strong_redirector",
        "tricheur",
        "update",
        "vpn",
        "warez",
        "webmail",
    ]

    return {cat: f"{base_url}/{cat}.tar.gz" for cat in categories}


def get_ut1_full_archive_url() -> str:
    return "https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz"


def map_ut1_category(ut1_name: str) -> str:
    return UT1_CATEGORY_MAPPING.get(ut1_name.lower(), ut1_name.lower())


def detect_ut1_format(content: bytes) -> bool:
    try:
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as tar:
            for member in tar.getmembers()[:20]:
                if "domains" in member.name:
                    return True
        return False
    except Exception:
        return False


__all__ = [
    "UT1_CATEGORY_MAPPING",
    "detect_ut1_format",
    "get_ut1_category_urls",
    "get_ut1_full_archive_url",
    "map_ut1_category",
    "parse_ut1_archive",
    "parse_ut1_domains",
    "parse_ut1_single_category",
]
