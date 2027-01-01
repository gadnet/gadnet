from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

DATA = Path(__file__).resolve().parents[3] / "router/api" / "data"
CATALOG = json.loads((DATA / "iot_devices.json").read_text(encoding="utf-8"))
IEEE = {
    k: v
    for k, v in json.loads(
        (DATA / "oui_vendors.json").read_text(encoding="utf-8")
    ).items()
    if not k.startswith("_")
}
ALIASES = {
    k: v for k, v in CATALOG["ieee_vendor_aliases"].items() if not k.startswith("_")
}
CONVENTIONS = {"52:54:00": "QEMU/KVM", "08:00:27": "Oracle VirtualBox"}
_STOP = {
    "inc",
    "co",
    "ltd",
    "llc",
    "corp",
    "corporation",
    "company",
    "limited",
    "technology",
    "technologies",
    "electronics",
    "communications",
    "the",
    "of",
    "and",
    "gmbh",
    "ag",
    "sa",
    "bv",
    "international",
    "systems",
    "group",
    "industrial",
    "smart",
    "home",
    "network",
    "networks",
    "digital",
    "shenzhen",
    "beijing",
    "hangzhou",
    "zhejiang",
    "guangdong",
    "shanghai",
    "china",
    "products",
    "devices",
    "device",
    "intelligent",
    "intelligence",
    "information",
    "science",
    "sciences",
    "tech",
    "trading",
    "plc",
    "kg",
}


def _tokens(name: str) -> set[str]:
    return {
        t
        for t in re.split(r"[^a-z0-9]+", name.lower())
        if len(t) > 1 and t not in _STOP
    }


def _owned_by(name: str, oui: str) -> bool:
    registered = IEEE.get(oui.upper())
    if registered is None:
        return False
    if _tokens(name) & _tokens(registered):
        return True
    return any(a in registered.lower() for a in ALIASES.get(name.lower(), []))


def test_checksum_sidecar_matches() -> None:
    sidecar = DATA / "checksums" / "iot_devices.json.sha256"
    expected = sidecar.read_text(encoding="utf-8").split()[0]
    assert (
        hashlib.sha256((DATA / "iot_devices.json").read_bytes()).hexdigest() == expected
    )


def test_every_curated_vendor_oui_belongs_to_that_vendor() -> None:
    wrong = [
        (oui, name, IEEE.get(oui))
        for oui, name in CATALOG["mac_vendors"].items()
        if not oui.startswith("_")
        and oui not in CONVENTIONS
        and not _owned_by(name, oui)
    ]
    assert wrong == []


def test_every_model_oui_belongs_to_the_models_brand() -> None:
    wrong = [
        (d["brand"], d["model"], oui, IEEE.get(oui))
        for category in CATALOG["categories"].values()
        for d in category["devices"]
        for oui in d.get("mac_oui", [])
        if not _owned_by(d["brand"], oui)
    ]
    assert wrong == []


def test_no_locally_administered_prefix_outside_the_vm_conventions() -> None:
    ouis = [o for o in CATALOG["mac_vendors"] if not o.startswith("_")]
    ouis += [
        o
        for category in CATALOG["categories"].values()
        for d in category["devices"]
        for o in d.get("mac_oui", [])
    ]
    laa = {o for o in ouis if int(o[:2], 16) & 0x02 and o not in CONVENTIONS}
    assert laa == set()


@pytest.mark.parametrize(
    "brand", ["Apple", "Google", "Amazon", "Samsung", "Ubiquiti", "TP-Link"]
)
def test_multi_product_brands_carry_no_model_oui(brand: str) -> None:
    carried = [
        d["model"]
        for category in CATALOG["categories"].values()
        for d in category["devices"]
        if d["brand"] == brand and d.get("mac_oui")
    ]
    assert carried == []


def test_vendor_type_overrides_use_known_types() -> None:
    from api.devices.identity import DEVICE_TYPE_ICONS

    bad = {
        vendor: kind
        for vendor, kind in CATALOG["vendor_type_overrides"].items()
        if not vendor.startswith("_") and kind not in DEVICE_TYPE_ICONS
    }
    assert bad == {}


def test_every_category_maps_to_a_device_type() -> None:
    from api.devices.iot_database import CATEGORY_DEVICE_TYPES

    assert set(CATALOG["categories"]) <= set(CATEGORY_DEVICE_TYPES)


def test_the_validation_fallback_table_agrees_with_the_registry() -> None:
    from api.infrastructure.validation.validation_utils import ValidationUtils

    wrong = [
        (oui, name, IEEE.get(oui))
        for oui, name in ValidationUtils.KNOWN_VENDOR_OUIS.items()
        if oui not in CONVENTIONS and not _owned_by(name, oui)
    ]
    assert wrong == []
