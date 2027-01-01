#!/usr/bin/env python3

from __future__ import annotations

import importlib
import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_block_domain_request_model_normalises() -> None:
    from api.network.dns_filter.models import BlockDomainRequest

    request = BlockDomainRequest(domain="  Example.COM.  ")
    assert request.domain == "example.com"


def test_block_domain_request_rejects_invalid() -> None:
    from pydantic import ValidationError

    from api.network.dns_filter.models import BlockDomainRequest

    with pytest.raises(ValidationError):
        BlockDomainRequest(domain="not a domain")
    with pytest.raises(ValidationError):
        BlockDomainRequest(domain="x" * 300)


def test_block_domain_response_envelope_present() -> None:
    from api.network.dns_filter import api_response_models as m
    from api.network.dns_filter.api_envelopes import SuccessEnvelope

    assert "BlockDomainResponse" in m.__all__
    assert issubclass(m.BlockDomainResponse, SuccessEnvelope)
    fields = set(m.BlockDomainResponse.model_fields.keys())
    for required in ("success", "message", "domain", "already_blocked", "override"):
        assert required in fields, f"{required} missing from BlockDomainResponse"


def test_block_domain_endpoint_registered() -> None:
    from api.admin.routes.dns_filter import dns_filter_router

    routes = {
        (r.path, tuple(sorted(r.methods or ()))) for r in dns_filter_router.routes
    }
    assert (
        "/dns-filter/devices/{device_uuid}/blacklist",
        ("POST",),
    ) in routes, "Block Now endpoint not registered on dns_filter_router"


def test_block_domain_endpoint_uses_201_and_response_model() -> None:
    src = (REPO_ROOT / "router/api/admin/routes/dns_filter.py").read_text(
        encoding="utf-8"
    )
    pattern = re.compile(
        r'@dns_filter_router\.post\(\s*"/dns-filter/devices/\{device_uuid\}/blacklist"'
        r"[^)]*response_model=BlockDomainResponse[^)]*status_code=201",
        re.DOTALL,
    )
    assert pattern.search(src), (
        "F-DNS.14.1 regression: Block Now endpoint must declare "
        "response_model=BlockDomainResponse and status_code=201"
    )


def test_block_now_button_and_i18n_in_dns_filter_js() -> None:
    src = (REPO_ROOT / "router/api/static/js/dns-filter.js").read_text(encoding="utf-8")
    assert "_promptBlockDomain" in src, "Block Now handler missing"
    assert "dnsFilter.button.blockNow" in src, "Block Now i18n key missing"
    assert "/blacklist" in src, "Block Now POST URL missing"


@pytest.mark.parametrize(
    "key",
    [
        "dnsFilter.button.blockNow",
        "dnsFilter.modal.blockNow.title",
        "dnsFilter.modal.blockNow.placeholder",
        "dnsFilter.toast.blockNowSuccess",
        "dnsFilter.toast.blockNowFailed",
    ],
)
def test_block_now_i18n_keys_present(key: str) -> None:
    en = json.loads(
        (REPO_ROOT / "router/api/static/data/i18n/en/messages.json").read_text(
            encoding="utf-8"
        )
    )
    pl = json.loads(
        (REPO_ROOT / "router/api/static/data/i18n/pl/messages.json").read_text(
            encoding="utf-8"
        )
    )
    assert key in en, f"{key} missing from English messages"
    assert key in pl, f"{key} missing from Polish messages"


@pytest.mark.parametrize(
    "string",
    [
        "No sources configured",
        "Add external blocklists or whitelists to start filtering domains.",
        "No custom domains",
        "Add individual domains to your whitelist or blacklist.",
        "No named lists",
        "Create reusable domain lists that can be assigned to zones, devices, or users.",
        "No device overrides",
        "Configure custom DNS filtering rules for specific devices.",
        "No upstream resolvers configured.",
        "Add a resolver or use a preset above.",
    ],
)
def test_empty_state_strings_wrapped_in_gettext(string: str) -> None:
    src = (REPO_ROOT / "router/api/templates/dns_filter.html").read_text(
        encoding="utf-8"
    )
    bare = ">" + string + "<"
    assert bare not in src, (
        f"F-DNS.14.2 regression: {string!r} appears as raw text — "
        f"wrap in {{{{ _(...) }}}} for i18n coverage."
    )
    assert string in src, (
        f"F-DNS.14.2: {string!r} disappeared entirely; expected to "
        f"remain as the gettext key inside _(...)"
    )


def test_empty_state_polish_translations_present() -> None:
    po = (REPO_ROOT / "router/locale/pl/LC_MESSAGES/messages.po").read_text(
        encoding="utf-8"
    )
    for english, polish in [
        ("No sources configured", "Brak skonfigurowanych źródeł"),
        ("No custom domains", "Brak własnych domen"),
        ("No named lists", "Brak list nazwanych"),
        ("No device overrides", "Brak nadpisań dla urządzeń"),
        (
            "No upstream resolvers configured.",
            "Brak skonfigurowanych resolverów upstream.",
        ),
    ]:
        assert f'msgid "{english}"' in po, f"{english!r} missing msgid"
        assert f'msgstr "{polish}"' in po, f"{polish!r} missing msgstr"


def test_alpine_packages_includes_tldextract() -> None:
    src = (REPO_ROOT / "image/build-lib/alpine-packages.sh").read_text(encoding="utf-8")
    assert "py3-tldextract" in src, (
        "F-DNS.14.4 regression: py3-tldextract dropped from "
        "alpine-packages.sh — C2 detector will fall back to naive "
        "last-2-labels and misclassify multi-level TLDs."
    )


def test_safe_search_per_device_closure_documented() -> None:
    ucg_mod = importlib.import_module("api.network.dns_filter.unbound_config_generator")
    src = (
        REPO_ROOT / "router/api/network/dns_filter/unbound_config_generator.py"
    ).read_text(encoding="utf-8")
    assert (
        "DNS-FILT-MED-10 closure" in src
    ), "Per-device SafeSearch closure marker missing from SafeSearch helper"
    assert "view:" in src, "Unbound view: mechanism trade-off not documented"
    assert hasattr(
        ucg_mod, "SAFE_SEARCH_TAG"
    ), "Deck #8 regression: SAFE_SEARCH_TAG constant removed"
    assert hasattr(
        ucg_mod, "SAFE_SEARCH_RPZ_BASENAME"
    ), "Deck #8 regression: SAFE_SEARCH_RPZ_BASENAME constant removed"
