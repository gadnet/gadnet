import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from api.network.dns_filter import keyword_matching as words
from api.network.dns_filter.models import CustomDomainListCreate


@pytest.mark.parametrize(
    ("term", "text", "mode", "expected"),
    [
        ("kot", "kotem", "exact", False),
        ("kot", "kotem", "inflections", True),
        ("zamek", "zamku", "inflections", True),
        ("hazard", "hazrad", "inflections", False),
        ("hazard", "hazrad", "fuzzy", True),
        ("hazard", "hazad", "fuzzy", True),
        ("hazard", "hazaard", "fuzzy", True),
        ("hazard", "hazort", "fuzzy", False),
        ("kot", "kit", "fuzzy", False),
        ("kot", "kotlet", "inflections", False),
        ("zamek", "podzamkiem", "inflections", False),
        ("piłka", "PILKA", "exact", True),
        ("zamek", "zamkiem", "exact", False),
        ("zamek", "zamkiem", "inflections", True),
        ("czerwony kot", "czerwonym kotem", "inflections", True),
        ("qwertynazwax", "QWERTYNAZWAX", "inflections", True),
        ("C++", "C++", "exact", True),
        ("zamek", "niezamek", "inflections", False),
    ],
)
def test_real_dictionary_and_modes(term, text, mode, expected):
    entries = words.compile_terms([term], mode)
    assert bool(words.test_sentence(entries, mode, text)) is expected


def test_forms_are_dictionary_forms_not_arbitrary_suffixes():
    result = words.compile_terms(["zamek", "qwertynazwax"], "inflections")
    assert "zamku" in result[0]["variants"]
    assert "zamekabc" not in result[0]["variants"]
    assert result[1]["variants"] == ["qwertynazwax"]
    assert result[1]["dictionary_found"] is False


def test_phrase_expansion_is_bounded():
    with pytest.raises(ValueError, match="too many forms"):
        words.compile_terms(["zamek kot piłka czerwony zielony"], "inflections")


def test_invalid_mode_is_refused():
    with pytest.raises(ValidationError):
        CustomDomainListCreate(
            name="words",
            list_type="blacklist",
            entry_type="keyword",
            keyword_matching="hash",
        )


def test_shared_client_vectors():
    vectors = json.loads(
        (Path(__file__).parents[2] / "fixtures/keyword-modes.json").read_text(
            encoding="utf-8"
        )
    )
    for row in vectors:
        assert (
            words.compile_terms([row["term"]], row["mode"])[0]["variants"]
            == row["variants"]
        )
        assert (
            bool(
                words.test_sentence(
                    [
                        {
                            "term": row["term"],
                            "variants": row["variants"],
                            "typos": row["typos"],
                        }
                    ],
                    row["mode"],
                    row["text"],
                )
            )
            == row["hit"]
        )


def test_preview_uses_admin_auth_and_does_not_save(monkeypatch):
    from api.admin.routes.dns_filter import dns_filter_router
    from api.auth import User
    from api.auth.dependencies import (
        get_current_user_from_request,
        verify_csrf_token_state_changing,
    )

    app = FastAPI()
    app.include_router(dns_filter_router)
    admin = User.model_construct(username="boss", roles=["admin"])
    app.dependency_overrides[get_current_user_from_request] = lambda: admin
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    save = AsyncMock()
    monkeypatch.setattr("api.core.database.db.set", save)
    with TestClient(app) as client:
        response = client.post(
            "/dns-filter/keywords/preview",
            json={"terms": ["zamek"], "matching": "inflections", "sentence": "O zamku"},
        )
        assert response.status_code == 200
        assert response.json()["hits"][0]["matched"] == "zamku"
        assert (
            client.post(
                "/dns-filter/keywords/preview",
                json={"terms": ["zamek"], "matching": "hash"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/dns-filter/keywords/preview", json={"sentence": "x" * 4001}
            ).status_code
            == 422
        )
        save.assert_not_called()
        app.dependency_overrides[get_current_user_from_request] = (
            lambda: User.model_construct(username="kid", roles=["user"])
        )
        assert (
            client.post(
                "/dns-filter/keywords/preview", json={"terms": ["zamek"]}
            ).status_code
            == 403
        )
    assert "O zamku" not in repr(save.call_args_list)


@pytest.mark.asyncio
async def test_list_compiler_stores_forms_and_preserves_legacy():
    from api.network.dns_filter.manager import DNSFilterManager
    from api.network.dns_filter.models import CustomDomainList

    row = CustomDomainList(
        name="words",
        list_type="blacklist",
        entry_type="keyword",
        domains=["zamek"],
        keyword_matching="inflections",
    )
    await DNSFilterManager._compile_keyword_variants(row)
    assert "zamku" in row.keyword_variants["zamek"]
    row.keyword_matching = "exact"
    await DNSFilterManager._compile_keyword_variants(row)
    assert row.keyword_variants == {"zamek": ["zamek"]}
    row.keyword_matching = None
    await DNSFilterManager._compile_keyword_variants(row)
    assert not row.keyword_variants
    row.entry_type = "domain"
    row.keyword_matching = "exact"
    with pytest.raises(ValueError):
        await DNSFilterManager._compile_keyword_variants(row)
