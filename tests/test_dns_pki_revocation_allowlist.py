from __future__ import annotations

import pytest

from api.network.dns_filter.manager import _pki_revocation_whitelist_domains

_DEVICE_EVIDENCE = ("ocsp.digicert.com", "crl3.digicert.com", "ctldl.windowsupdate.com")


def test_defaults_cover_the_domains_the_device_actually_blocked():
    allowed = _pki_revocation_whitelist_domains()
    assert allowed, "allowlist is empty with the shipped defaults"
    missing = [d for d in _DEVICE_EVIDENCE if d not in allowed]
    assert not missing, f"not force-allowed: {missing}"


def test_master_switch_disables_the_allowlist(monkeypatch):
    from api.core.config import get_config

    network = get_config().network
    monkeypatch.setattr(
        network, "PKI_REVOCATION_ALLOWLIST_ENABLED", False, raising=False
    )
    assert _pki_revocation_whitelist_domains() == set()


@pytest.mark.asyncio
async def test_blocklisted_revocation_domain_is_subtracted():
    allowed = _pki_revocation_whitelist_domains()
    blacklist = set(_DEVICE_EVIDENCE) | {"ads.example.com"}
    whitelist: set[str] = set()

    whitelist.update(allowed)
    blacklist.difference_update(allowed)

    assert "ads.example.com" in blacklist, "unrelated blocking must be unaffected"
    for domain in _DEVICE_EVIDENCE:
        assert domain not in blacklist, f"{domain} still blocked"
        assert domain in whitelist


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__])
