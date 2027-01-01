from __future__ import annotations

import re
from textwrap import shorten
from typing import NamedTuple

from .assistant_models import HelpExample
from .inventory_index import normalized
from .knowledge_catalog import (
    CREDENTIAL_DISCLOSURE_QUESTIONS,
    NETWORK_AND_SECURITY_ARTICLES,
    Article,
)
from .operational_knowledge import ADMINISTRATOR_ARTICLES
from .tts import MAX_TTS_LENGTH

_ARTICLES = (
    Article(
        ("dns", "system nazw domenowych"),
        "DNS pomaga urządzeniom znaleźć adres IP przypisany do nazwy domeny. "
        "Zapytanie trafia do resolvera, który może wykorzystać wcześniejszy wynik lub zapytać inne serwery DNS.",
        "DNS helps devices find the IP address associated with a domain name. "
        "A resolver can reuse a cached answer or ask other DNS servers.",
        "IETF RFC 1034",
        "https://www.rfc-editor.org/rfc/rfc1034",
    ),
    Article(
        ("dhcp", "dhcpv4"),
        "DHCPv4 automatycznie przydziela urządzeniu adres IPv4 na określony czas i może przekazać "
        "ustawienia sieci, takie jak adres bramy i serwerów DNS.",
        "DHCPv4 automatically leases an IPv4 address to a device and can supply network settings "
        "such as the gateway and DNS servers.",
        "IETF RFC 2131",
        "https://www.rfc-editor.org/rfc/rfc2131",
    ),
    Article(
        ("zero trust", "architektura zero trust"),
        "Zero trust oznacza, że sama obecność w sieci lokalnej nie daje dostępu. "
        "System sprawdza tożsamość i uprawnienia przed udzieleniem dostępu do konkretnego zasobu.",
        "Zero trust means that being on the local network alone does not grant access. "
        "The system checks identity and permissions before granting access to a specific resource.",
        "NIST SP 800-207",
        "https://csrc.nist.gov/pubs/sp/800/207/final",
    ),
    Article(
        (
            "ransomware",
            "przed ransomware",
            "po ataku ransomware",
            "ransomware attack",
            "po ransomware",
        ),
        "Ransomware może zaszyfrować pliki lub zagrozić ujawnieniem danych. Aktualizuj urządzenia "
        "i regularnie sprawdzaj kopie zapasowe przechowywane poza siecią. "
        "Jeśli podejrzewasz infekcję, odłącz dotknięte urządzenie od Wi-Fi i kabla sieciowego. "
        "Zachowaj logi i zgłoś incydent zespołowi bezpieczeństwa. Odtwarzaj dane ze sprawdzonej kopii po ustaleniu zasięgu incydentu.",
        "Ransomware can encrypt files or threaten to disclose data. Patch devices and regularly "
        "test offline backups. If you suspect an infection, "
        "disconnect the affected device from Wi-Fi and Ethernet. Preserve logs, report it to your "
        "security team and restore from a verified backup after determining the scope.",
        "CISA StopRansomware Guide",
        "https://www.cisa.gov/sites/default/files/2025-03/StopRansomware-Guide%20508.pdf",
    ),
    Article(
        (
            "mfa",
            "2fa",
            "uwierzytelnianie wieloskładnikowe",
            "multifactor authentication",
        ),
        "MFA wymaga co najmniej dwóch różnych rodzajów dowodu tożsamości. "
        "Włącz je przede wszystkim dla poczty, bankowości i kont administratora. "
        "Przechowuj kody odzyskiwania w bezpiecznym miejscu.",
        "MFA requires at least two different types of evidence to verify your identity. "
        "Enable it first for email, banking and administrator accounts. Store recovery codes securely.",
        "CISA Secure Our World",
        "https://www.cisa.gov/sites/default/files/2024-08/CISA-SOW-Opportunities-Guide.pdf",
    ),
    Article(
        (
            "cyberbezpieczeństwo",
            "cybersecurity",
            "bezpieczeństwo w sieci",
            "online safety",
            "jak zadbać o cyberbezpieczeństwo",
            "jak zabezpieczyć się w internecie",
            "how can i stay safe online",
        ),
        "Zacznij od automatycznych aktualizacji, osobnych haseł w menedżerze haseł i MFA na ważnych "
        "kontach. Weryfikuj niespodziewane prośby o hasło lub płatność przez znany kanał kontaktu.",
        "Start with automatic updates, unique passwords stored in a password manager and MFA on "
        "important accounts. Verify unexpected password or payment requests through a known channel.",
        "CISA Secure Our World",
        "https://www.cisa.gov/sites/default/files/2024-08/CISA-SOW-Opportunities-Guide.pdf",
        english_topic="cybersecurity",
    ),
    *NETWORK_AND_SECURITY_ARTICLES,
    *ADMINISTRATOR_ARTICLES,
)

_TOPICS = {
    normalized(alias): article for article in _ARTICLES for alias in article.aliases
}
_LIVE_ALIASES = frozenset(
    normalized(alias) for article in _ARTICLES for alias in article.live_aliases
)
_DISCLOSURE_QUESTIONS = frozenset(
    normalized(question) for question in CREDENTIAL_DISCLOSURE_QUESTIONS
)
_QUESTION = re.compile(
    r"(?:(?P<lead>co to(?: jest| znaczy)?|co oznacza|czym jest|jak dziala|do czego sluzy|wyjasnij(?: pojecie)?|jak rozpoznac|"
    r"jak sie chronic|co (?:zrobic|robic)|what is|what s|what does|how does|explain|"
    r"how (?:to|do i) (?:spot|recognize|respond to)) )?"
    r"(?:(?:a|an|the) )?(?P<topic>.+?)(?: mean| work| used for)?"
)
_DNS_TRANSPORT_COMPARISON = re.compile(
    r"(?:czym roznia sie doh dot i doq|how do doh dot and doq differ|doh (?:vs|versus) dot (?:vs|versus) doq)"
)
_COMPARISONS = (
    re.compile(r"(?:jaka (?:jest )?)?roznica miedzy (?P<left>.+?) a (?P<right>.+)"),
    re.compile(r"czym rozni sie (?P<left>.+?) od (?P<right>.+)"),
    re.compile(
        r"(?:(?:what is|what s) the )?difference between (?P<left>.+?) and (?P<right>.+)"
    ),
    re.compile(r"how do (?P<left>.+?) and (?P<right>.+) differ"),
    re.compile(r"(?P<left>.+?) (?:a|vs|versus) (?P<right>.+)"),
)
_SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s+(?=[A-ZĄĆĘŁŃÓŚŹŻ])")
_EDUCATIONAL_LEAD = re.compile(
    r"^(?:(?:please|prosz[ęe])\s+)?"
    r"(?:(?:(?:can|could|would) you (?:please )?)?(?:explain(?: to me)?|help me understand)"
    r"|(?:wyja[śs]nij|wyt[łl]umacz)(?: mi)?"
    r"|czy mo[żz]esz (?:mi )?(?:wyja[śs]ni[ćc]|wyt[łl]umaczy[ćc])"
    r"|co oznacza|czym jest)",
    re.IGNORECASE,
)
_PLAIN_LANGUAGE = r"(?:in (?:simple terms|plain english|plain language)|prostymi slowami|w prostych slowach)"
_DEFINITION_WRAPPER = re.compile(
    rf"(?:{_PLAIN_LANGUAGE} )?"
    r"(?:(?:(?:can|could|would) you (?:please )?)?(?:explain(?: to me)?|help me understand)"
    r"|(?:wyjasnij|wytlumacz)(?: mi)?|czy mozesz (?:mi )?(?:wyjasnic|wytlumaczyc))"
    rf"(?: {_PLAIN_LANGUAGE})? (?P<topic>.+?)(?: {_PLAIN_LANGUAGE})?"
)
_INDIRECT_DEFINITION = re.compile(r"what (?:a |an |the )?(?P<topic>.+?) (?:is|means)")
_SEMANTIC_TOPICS = {
    alias: article for alias, article in _TOPICS.items() if len(alias) >= 3
}
_SEMANTIC_TOPIC_WORDS = max(len(alias.split()) for alias in _SEMANTIC_TOPICS)
_KNOWLEDGE_CANDIDATE_LIMIT = 6


class TopicMatch(NamedTuple):
    article: Article
    phrase: str


def educational_candidates(prompt: str) -> tuple[TopicMatch, ...]:
    from .command_intent import has_clause_boundary

    text = prompt.strip()
    lead = _EDUCATIONAL_LEAD.match(text)
    if lead is None or lead.end() == len(text) or not text[lead.end()].isspace():
        return ()
    subject = text[lead.end() :].strip()
    if has_clause_boundary(subject):
        return ()
    words = normalized(subject).split()
    if not 1 <= len(words) <= 64:
        return ()
    matches: dict[Article, tuple[int, int, str]] = {}
    for start in range(len(words)):
        for width in range(1, min(len(words) - start, _SEMANTIC_TOPIC_WORDS) + 1):
            phrase = " ".join(words[start : start + width])
            if article := _SEMANTIC_TOPICS.get(phrase):
                match = (width, len(phrase), phrase)
                if match > matches.get(article, (0, 0, "")):
                    matches[article] = match
    ranked = sorted(matches, key=matches.__getitem__, reverse=True)
    return tuple(
        TopicMatch(article, matches[article][2])
        for article in ranked[:_KNOWLEDGE_CANDIDATE_LIMIT]
    )


def _comparison_topic(text: str) -> Article | None:
    first, _, remainder = text.partition(" ")
    return _TOPICS.get(text) or (
        _TOPICS.get(remainder) if first in {"a", "an", "the"} else None
    )


def _articles_for_prompt(prompt: str) -> tuple[Article, ...]:
    text = normalized(prompt)
    if _DNS_TRANSPORT_COMPARISON.fullmatch(text):
        return (_TOPICS["doh"], _TOPICS["dot"], _TOPICS["doq"])
    for comparison in _COMPARISONS:
        if match := comparison.fullmatch(text):
            left = _comparison_topic(match["left"])
            right = _comparison_topic(match["right"])
            if left is not None and right is not None:
                return (left,) if left is right else (left, right)

    if text in _TOPICS and text not in _LIVE_ALIASES:
        return (_TOPICS[text],)
    match = _QUESTION.fullmatch(text)
    article = _TOPICS.get(match["topic"]) if match else None
    if (
        match is not None
        and article is not None
        and (match["topic"] not in _LIVE_ALIASES or match["lead"])
    ):
        if match["topic"] in _LIVE_ALIASES and match["lead"] in ("what is", "what s"):
            from .intent import simple_read_request

            direct = simple_read_request(prompt)
            if direct is not None and direct.operation == "get_wan_address":
                return ()
        return (article,)
    if wrapper := _DEFINITION_WRAPPER.fullmatch(text):
        body = wrapper["topic"]
        if article := _comparison_topic(body):
            return (article,)
        if embedded := _INDIRECT_DEFINITION.fullmatch(body) or _QUESTION.fullmatch(
            body
        ):
            if article := _TOPICS.get(embedded["topic"]):
                return (article,)
    return ()


def matches_prompt(prompt: str) -> bool:
    return bool(_articles_for_prompt(prompt))


def is_credential_disclosure_question(normalized_prompt: str) -> bool:
    return normalized_prompt in _DISCLOSURE_QUESTIONS


def help_examples() -> list[HelpExample]:
    examples: list[HelpExample] = []
    for article in _ARTICLES:
        polish = article.polish_topic or article.aliases[0]
        english = article.english_topic or article.aliases[0]
        examples.append(
            {
                "pl": f"Wyjaśnij pojęcie „{polish}”",
                "en": f"Explain {english}",
                "keywords": article.aliases,
            }
        )
    return examples


def answer(prompt: str, language: str) -> dict | None:
    articles = _articles_for_prompt(prompt)
    if not articles:
        return None
    return render_articles(articles, language)


def render_articles(articles: tuple[Article, ...], language: str) -> dict:
    sources = dict.fromkeys(
        pair
        for article in articles
        for pair in ((article.source, article.url), *article.extra_sources)
    )
    paragraphs = [
        article.pl if language == "pl" else article.en for article in articles
    ]
    message = "\n\n".join(paragraphs)
    speech_text = message
    if len(paragraphs) > 1 and len(message) > MAX_TTS_LENGTH:
        budget = (MAX_TTS_LENGTH - len(paragraphs) + 1) // len(paragraphs)
        speech_text = " ".join(
            shorten(
                _SENTENCE_BREAK.split(paragraph, maxsplit=1)[0], budget, placeholder="…"
            )
            for paragraph in paragraphs
        )
    return {
        "success": True,
        "message": message,
        "speech_text": speech_text,
        "details": {
            "sources": [{"label": label, "url": url} for label, url in sources]
        },
    }
