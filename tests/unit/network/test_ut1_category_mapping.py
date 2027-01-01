from __future__ import annotations

from api.network.dns_filter.ut1_parser import (
    UT1_CATEGORY_MAPPING,
    get_ut1_category_urls,
)


def test_hate_sites_count_as_violence():
    assert UT1_CATEGORY_MAPPING["agressif"] == "violence"


def test_dangerous_material_counts_as_weapons():
    assert UT1_CATEGORY_MAPPING["dangerous_material"] == "weapons"


def test_every_family_safe_category_has_a_published_ut1_list():
    published = set(get_ut1_category_urls())
    reachable = {
        UT1_CATEGORY_MAPPING[name] for name in published if name in UT1_CATEGORY_MAPPING
    }
    for category in (
        "adult",
        "mixed_adult",
        "gambling",
        "drugs",
        "violence",
        "weapons",
        "dating",
    ):
        assert category in reachable, category
