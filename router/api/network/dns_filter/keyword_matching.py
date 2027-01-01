from __future__ import annotations

import itertools
import json
import re
import sqlite3
import unicodedata
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).resolve().parents[2] / "data/keyword_dictionary"
MAX_FORMS = 256
MAX_TOTAL_FORMS = 16000
MODES = ("exact", "inflections", "fuzzy")


def fold(value: str) -> str:
    value = unicodedata.normalize("NFKD", value)
    return (
        "".join(c for c in value if not unicodedata.category(c).startswith("M"))
        .replace("ł", "l")
        .replace("Ł", "L")
        .lower()
    )


@lru_cache(maxsize=1)
def _rules():
    return tuple(
        (flag, strip, add, fold(strip), fold(add), re.compile(condition + "$"))
        for flag, strip, add, condition in json.loads(
            (DATA / "suffixes.json").read_text(encoding="utf-8")
        )
    )


@lru_cache(maxsize=512)
def word_forms(word: str) -> tuple[tuple[str, ...], bool]:
    value = fold(word)
    candidates = {value}
    for _, _, _, strip, add, _ in _rules():
        if not add or value.endswith(add):
            candidates.add((value[: -len(add)] if add else value) + strip)
    stems = []
    values = sorted(candidates)
    with sqlite3.connect(
        (DATA / "pl.sqlite").as_uri() + "?mode=ro&immutable=1", uri=True
    ) as db:
        for start in range(0, len(values), 200):
            chunk = values[start : start + 200]
            stems.extend(
                db.execute(
                    "SELECT stem, flags FROM words WHERE folded IN ("
                    + ",".join("?" for _ in chunk)
                    + ")",
                    chunk,
                )
            )
    result = {word.lower()}
    known = False
    for stem, flags in stems:
        forms = {stem}
        for flag, strip, add, _, _, condition in _rules():
            if (
                flag in flags
                and condition.search(stem)
                and (not strip or stem.endswith(strip))
            ):
                forms.add((stem[: -len(strip)] if strip else stem) + add)
        if any(fold(form) == value for form in forms):
            known = True
            result.update(form.lower() for form in forms)
    if len(result) > MAX_FORMS:
        raise ValueError(
            "This word has too many dictionary forms. Use exact matching or a more specific phrase."
        )
    return tuple(sorted(result, key=lambda item: (len(item), item.lower()))), known


def compile_terms(terms: list[str], mode: str) -> list[dict]:
    if mode not in MODES:
        raise ValueError("Unknown keyword matching mode")
    result = []
    count = 0
    for term in terms:
        variants = [term]
        known = False
        parts = re.split(r"([^\W\d_]+)", term, flags=re.UNICODE)
        if mode != "exact":
            choices = []
            known_parts = []
            for index, part in enumerate(parts):
                if index % 2:
                    forms, found = word_forms(part)
                    choices.append(forms)
                    known_parts.append(found)
                else:
                    choices.append((part,))
            size = 1
            for choice in choices:
                size *= len(choice)
                if size > MAX_FORMS:
                    raise ValueError(
                        "This phrase has too many forms. Use exact matching or shorter entries."
                    )
            variants = sorted(
                {"".join(items) for items in itertools.product(*choices)},
                key=lambda item: (len(item), item.lower()),
            )
            known = bool(known_parts) and all(known_parts)
        count += len(variants)
        if count > MAX_TOTAL_FORMS:
            raise ValueError(
                "Too many keyword forms in one list. Use exact matching or fewer entries."
            )
        result.append(
            {
                "term": term,
                "variants": variants,
                "dictionary_found": known,
                "typos": mode == "fuzzy"
                and bool(re.fullmatch(r"[a-z]{6,64}", fold(term))),
            }
        )
    return result


def one_edit(left: str, right: str) -> bool:
    if abs(len(left) - len(right)) > 1:
        return False
    index = 0
    while index < min(len(left), len(right)) and left[index] == right[index]:
        index += 1
    if index == min(len(left), len(right)):
        return True
    if len(left) == len(right):
        return left[index + 1 :] == right[index + 1 :] or (
            index + 1 < len(left)
            and left[index] == right[index + 1]
            and left[index + 1] == right[index]
            and left[index + 2 :] == right[index + 2 :]
        )
    if len(left) > len(right):
        return left[index + 1 :] == right[index:]
    return left[index:] == right[index + 1 :]


def test_sentence(entries: list[dict], mode: str, text: str) -> list[dict]:
    normalized = fold(text)
    tokens = re.findall(r"[^\W_]+", normalized, flags=re.UNICODE)
    hits = []
    for entry in entries:
        match = None
        for variant in entry["variants"]:
            pattern = re.escape(fold(variant)).replace(r"\ ", r"[\s\-_+]+")
            found = re.search(r"(?<![^\W_])(?:" + pattern + r")(?![^\W_])", normalized)
            if found:
                match = {
                    "term": entry["term"],
                    "matched": found.group(),
                    "kind": (
                        "exact"
                        if fold(variant) == fold(entry["term"])
                        else "inflection"
                    ),
                }
                break
        if match is None and mode == "fuzzy" and entry["typos"]:
            for token in tokens:
                variant = next(
                    (
                        v
                        for v in entry["variants"]
                        if re.fullmatch(r"[a-z]{6,64}", fold(v))
                        and one_edit(fold(v), token)
                    ),
                    None,
                )
                if variant is not None:
                    match = {"term": entry["term"], "matched": token, "kind": "typo"}
                    break
        if match:
            hits.append(match)
    return hits
