from __future__ import annotations

import importlib.util
import json
import logging
import sys
import types
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
CATALOG = json.loads(
    (ROOT / "router/api/data/iot_devices.json").read_text(encoding="utf-8")
)


@pytest.fixture(scope="module")
def database():
    name = "_catalog_expansion.devices.iot_database"
    logger_name = "_catalog_expansion.infrastructure.logging.logger_factory"
    logger_module = types.ModuleType(logger_name)
    logger_module.get_module_logger = logging.getLogger
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "router/api/devices/iot_database.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[logger_name] = logger_module
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
        yield module.iot_database
    finally:
        sys.modules.pop(name, None)
        sys.modules.pop(logger_name, None)


@pytest.mark.parametrize(
    ("hostname", "brand", "model", "category"),
    [
        ("shelly1-aabbcc", "Shelly", "1", "smart_plugs_switches"),
        ("shelly1pm-aabbcc", "Shelly", "1PM", "smart_plugs_switches"),
        ("shellyswitch25-aabbcc", "Shelly", "2.5", "smart_plugs_switches"),
        ("shellyplug-s-aabbcc", "Shelly", "Plug S", "smart_plugs_switches"),
        ("shellyplug-aabbcc", "Shelly", "Plug", "smart_plugs_switches"),
        ("shellyix3-aabbcc", "Shelly", "i3", "smart_plugs_switches"),
        ("shellyplus1-aabbcc", "Shelly", "Plus 1", "smart_plugs_switches"),
        ("shellyplus1pm-aabbcc", "Shelly", "Plus 1PM", "smart_plugs_switches"),
        ("shellyplus2pm-aabbcc", "Shelly", "Plus 2PM", "smart_plugs_switches"),
        ("shellypro4pm-aabbcc", "Shelly", "Pro 4PM", "smart_plugs_switches"),
        ("shellyrgbw2-aabbcc", "Shelly", "RGBW2", "smart_lighting"),
        ("shellyem-aabbcc", "Shelly", "EM", "sensors"),
        ("shellyem3-aabbcc", "Shelly", "3EM", "sensors"),
        ("shellypro3em-aabbcc", "Shelly", "Pro 3EM", "sensors"),
        ("shellyht-aabbcc", "Shelly", "H&T", "sensors"),
        ("shellyflood-aabbcc", "Shelly", "Flood", "sensors"),
        ("shellydw2-aabbcc", "Shelly", "Door/Window 2", "sensors"),
        ("esphome-aabbcc", "ESPHome", "Open firmware device", "industrial_iot"),
        ("octopi", "OctoPrint", "OctoPi print server", "printers"),
        ("PrusaLink", "Prusa", "PrusaLink print server", "printers"),
        ("dirigera", "IKEA", "DIRIGERA Hub", "home_assistants"),
        ("sonoff-ihost", "Sonoff", "iHost", "home_assistants"),
        ("aqara-border-router", "Aqara", "Border Router Plug", "matter_thread"),
        ("aqara-doorbell", "Aqara", "Doorbell Camera Hub G410", "security_cameras"),
        ("tapo-p125m", "TP-Link", "Tapo P125M", "smart_plugs_switches"),
        ("g5-bullet", "Ubiquiti", "UniFi Protect G5", "security_cameras"),
    ],
)
def test_specific_hints_select_the_right_model(
    database, hostname, brand, model, category
):
    match = database.identify_device(hostname=hostname, mac_address="02:11:22:33:44:55")
    assert match is not None
    assert (match.device.brand, match.device.model, match.device.category) == (
        brand,
        model,
        category,
    )


@pytest.mark.parametrize(
    "hostname",
    ["ubnt-ap", "tapo", "shelly", "shellyplus99-aabbcc", "desktop-prusalinker"],
)
def test_ambiguous_names_do_not_invent_models(database, hostname):
    assert database.identify_device(hostname=hostname) is None


@pytest.mark.parametrize(
    ("hostname", "brand"),
    [
        ("tapo-c120", "TP-Link"),
        ("shellyplus99-aabbcc", "Shelly"),
        ("esphome-test", "ESPHome"),
    ],
)
def test_brand_hints_survive_without_a_specific_model(database, hostname, brand):
    assert database.get_brand_from_hostname(hostname) == brand


def test_no_duplicate_model_or_pattern_across_categories():
    devices = [d for c in CATALOG["categories"].values() for d in c["devices"]]
    models = Counter((d["brand"], d["model"]) for d in devices)
    patterns = Counter(p for d in devices for p in d["patterns"])
    assert all(count == 1 for count in models.values())
    assert all(count == 1 for count in patterns.values())


def test_expansion_does_not_claim_shared_radio_ouis():
    for category in CATALOG["categories"].values():
        for device in category["devices"]:
            if device["brand"] in {"Shelly", "ESPHome", "OctoPrint", "Prusa"}:
                assert device["mac_oui"] == []


@pytest.mark.parametrize(
    ("name", "category"),
    [
        ("shellypro3em-aabbcc.local", "sensors"),
        ("shellyplus1pm-aabbcc.local", "smart_plugs_switches"),
        ("octopi.local", "printers"),
        ("PrusaLink.local", "printers"),
        ("esphome-aabbcc.local", "industrial_iot"),
    ],
)
def test_mdns_uses_the_same_catalogue_hints(database, name, category):
    match = database.identify_device(mdns_name=name)
    assert match is not None
    assert match.device.category == category


def test_catalogue_structure_stays_compatible(database):
    module = sys.modules[type(database).__module__]
    assert set(CATALOG["categories"]) <= set(module.CATEGORY_DEVICE_TYPES)
    for category in CATALOG["categories"].values():
        assert category["risk_level"] in CATALOG["security_profiles"]
        for device in category["devices"]:
            assert set(device) == {"brand", "model", "patterns", "mac_oui"}
            assert device["brand"].strip() and device["model"].strip()
            assert device["patterns"]
            assert all(
                isinstance(p, str) and p.strip() == p for p in device["patterns"]
            )
