import json

import pytest

from api.updates.distribution import headers_for


@pytest.mark.parametrize(
    ("origin", "allowed"),
    [
        ("https://updates.gadnet.pl", True),
        ("http://updates.gadnet.pl", False),
        ("https://updates.gadnet.pl.example.org", False),
        ("https://updates.gadnet.pl:9443", False),
    ],
)
def test_distribution_origin_and_marker(tmp_path, origin, allowed):
    marker = tmp_path / "GADNETID.JSN"
    identifier, mac = "a" * 32, "b" * 64
    marker.write_bytes(
        json.dumps({"distribution_id": identifier, "mac": mac}).encode().ljust(512)
    )
    result = headers_for(origin + "/v1/manifest.json", marker)
    assert result == (
        {"X-Gadnet-Distribution": identifier + "." + mac} if allowed else {}
    )


def test_missing_or_damaged_marker(tmp_path):
    path = tmp_path / "GADNETID.JSN"
    url = "https://updates.gadnet.pl/v1/manifest.json"
    assert headers_for(url, path) == {}
    path.write_bytes(b"{} ".ljust(513))
    assert headers_for(url, path) == {}
