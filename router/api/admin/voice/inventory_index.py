from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from copy import copy
from difflib import SequenceMatcher
from heapq import nlargest
from threading import Lock
from typing import Any

_NON_WORD = re.compile(r"[^a-z0-9]+")
_PHONE_MODEL = re.compile(
    r"\b(?:iphone\b|pixel \d+|mi \d+[a-z]*\b|redmi (?:note )?\d+|poco [a-z]\d+|sm [agsfm]\d+)"
)
_ALIASES = ("id", "name", "username", "display_name", "hostname", "ip", "mac")
_NAMES = ("name", "display_name", "hostname")
_cache: dict = {}
_cache_lock = Lock()


def index_snapshot(kind: str, rows: list[dict]) -> RecordIndex:
    if kind not in {"device", "user"}:
        return RecordIndex(rows)
    signature = tuple(
        tuple(
            (key, type(value).__name__, str(value))
            for key, value in sorted(row.items())
        )
        for row in rows
    )
    with _cache_lock:
        cached = _cache.get(kind)
        reusable = cached[1] if cached is not None and cached[0] == signature else None
    if reusable is None:
        reusable = RecordIndex(rows)
        with _cache_lock:
            _cache[kind] = (signature, reusable)
    result = copy(reusable)
    result.rows = rows
    return result


def normalized(value: str) -> str:
    text = unicodedata.normalize("NFKD", str(value).casefold().replace("ł", "l"))
    return _NON_WORD.sub(
        " ", "".join(c for c in text if not unicodedata.combining(c))
    ).strip()


def _polish_genitive(name: str) -> str | None:
    if len(name) < 3 or not name.isalpha():
        return None
    if name.endswith(("ska", "cka")):
        return name[:-1] + "iej"
    if name.endswith(("ski", "cki")):
        return name + "ego"
    if name.endswith("ia"):
        return (
            name[:-1]
            if name.endswith(("cia", "nia", "sia", "zia"))
            else name[:-1] + "i"
        )
    if name.endswith("ja"):
        return name[:-2] + "i" if name[-3] in "aeiouy" else name[:-1] + "i"
    if name.endswith("a"):
        return name[:-1] + ("i" if name[-2] in "gkl" else "y")
    if name.endswith("ek"):
        return name[:-2] + "ka"
    if name[-1] in "bcdfghjklmnprstwz":
        return name + "a"
    return None


class RecordIndex:
    def __init__(self, rows: list[dict]) -> None:
        self.rows = rows
        self.aliases: dict[str, set[int]] = defaultdict(set)
        self.identifiers: dict[str, set[int]] = defaultdict(set)
        self.identifier_words = 1
        self.tokens: dict[str, set[int]] = defaultdict(set)
        self.name_tokens: dict[str, dict[str, set[int]]] = {
            key: defaultdict(set) for key in _NAMES
        }
        self.owners: dict[str, set[int]] = defaultdict(set)
        self.phones: set[int] = set()
        self.names: list[tuple[str, ...]] = []
        self.row_tokens: list[set[str]] = []
        for number, row in enumerate(rows):
            values = {key: normalized(row[key]) for key in _ALIASES if row.get(key)}
            for key in ("id", "ip", "mac"):
                if values.get(key):
                    self.identifiers[values[key]].add(number)
                    self.identifier_words = max(
                        self.identifier_words, len(values[key].split())
                    )
            for value in values.values():
                self.aliases[value].add(number)
            words = set(
                normalized(" ".join(str(value) for value in row.values())).split()
            )
            self.row_tokens.append(words)
            for word in words:
                self.tokens[word].add(number)
            for key in _NAMES:
                for word in values.get(key, "").split():
                    self.name_tokens[key][word].add(number)
            self.names.append(
                tuple(values.get(key, "") for key in ("name", "hostname"))
            )
            if isinstance(row.get("owner"), str):
                self.owners[row["owner"]].add(number)
            kind = normalized(row.get("type", ""))
            if kind in {"phone", "smartphone", "mobile"} or (
                kind in {"", "unknown", "none"}
                and _PHONE_MODEL.search(" ".join(self.names[-1]))
            ):
                self.phones.add(number)

    def exact(self, query: str) -> list[dict]:
        return [self.rows[number] for number in sorted(self.aliases.get(query, ()))]

    def mentioned_identifiers(self, query: str) -> set[int]:
        words = query.split()
        found: set[int] = set()
        for start in range(len(words)):
            for width in range(1, min(self.identifier_words, len(words) - start) + 1):
                found.update(
                    self.identifiers.get(" ".join(words[start : start + width]), ())
                )
        return found

    def words(self, query: str) -> list[dict]:
        words = set(query.split())
        found: set[int] = set()
        if words:
            for postings in self.name_tokens.values():
                found.update(
                    set.intersection(*(postings.get(word, set()) for word in words))
                )
        return [self.rows[number] for number in sorted(found)]

    def inflected_account_name(self, query: str) -> list[dict]:
        words = query.split()
        if not words:
            return []
        matches = []
        for row, (name, _) in zip(self.rows, self.names, strict=True):
            parts = name.split()
            if len(words) == 1:
                parts = parts[:1]
            if len(parts) == len(words) and all(
                asked in (stored, _polish_genitive(stored))
                for asked, stored in zip(words, parts, strict=True)
            ):
                matches.append(row)
        return matches

    def fuzzy(self, query: str) -> list[dict]:
        scores = []
        for number, names in enumerate(self.names):
            best = 0.0
            for name in names:
                comparison = SequenceMatcher(None, query, name)
                if (
                    comparison.real_quick_ratio() >= 0.82
                    and comparison.quick_ratio() >= 0.82
                ):
                    best = max(best, comparison.ratio())
            if best >= 0.82:
                scores.append((best, number))
        maximum = max((score for score, _ in scores), default=0.0)
        if maximum < 0.9:
            return []
        return [
            self.rows[number]
            for score, number in sorted(scores, reverse=True)
            if maximum - score < 0.08
        ]

    def select(
        self, prompt: str, owners: set[str], reference: str | None, limit: int
    ) -> list[dict[str, Any]]:
        words = set(prompt.split())
        candidates: set[int] = set()
        mentioned = self.mentioned_identifiers(prompt)
        candidates.update(mentioned)
        for word in words:
            candidates.update(self.tokens.get(word, ()))
        for owner in owners:
            candidates.update(self.owners.get(owner, ()))
            candidates.update(self.aliases.get(normalized(owner), ()))
        if reference:
            candidates.update(self.aliases.get(normalized(reference), ()))
        if not candidates:
            candidates.update(range(len(self.rows)))

        def score(number):
            row = self.rows[number]
            return (
                number in mentioned,
                any(
                    len(name) > 1 and f" {name} " in padded_prompt
                    for name in self.names[number]
                ),
                row.get("owner") in owners or row["id"] in owners,
                len(words & self.row_tokens[number]),
                row["id"] == reference,
                -number,
            )

        padded_prompt = f" {prompt} "
        return [self.rows[number] for number in nlargest(limit, candidates, key=score)]
