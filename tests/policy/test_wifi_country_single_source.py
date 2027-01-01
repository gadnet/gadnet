from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SETUP_AP = REPO / "router/api" / "network" / "wireless" / "setup_ap.py"
INITD_GADNET = REPO / "router" / "system" / "init.d" / "gadnet"
SYSTEM_CONF = REPO / "config" / "system.conf"


def test_wifi_country_is_declared_once() -> None:
    conf = SYSTEM_CONF.read_text(encoding="utf-8")
    matches = re.findall(r'^export WIFI_COUNTRY="([A-Z]{2})"', conf, re.MULTILINE)
    assert len(matches) == 1, "WIFI_COUNTRY must be declared exactly once"


def test_hostapd_config_reads_the_knob() -> None:
    text = SETUP_AP.read_text(encoding="utf-8")
    assert (
        "country_code=PL" not in text
    ), "the Setup AP's country code must come from WIFI_COUNTRY"
    assert "WIFI_COUNTRY" in text, "setup_ap.py must read WIFI_COUNTRY"


def test_regulatory_domain_reads_the_knob() -> None:
    text = INITD_GADNET.read_text(encoding="utf-8")
    assert (
        "iw reg set PL" not in text
    ), "the kernel regulatory domain must come from WIFI_COUNTRY, not a literal"
    assert "WIFI_COUNTRY" in text


def test_regulatory_domain_is_not_read_in_depend() -> None:
    text = INITD_GADNET.read_text(encoding="utf-8")
    start = text.index("depend() {")
    end = text.index("\n}", start)
    depend_block = text[start:end]
    assert "WIFI_COUNTRY" not in depend_block, (
        "OpenRC's gendepends sources every init script and load_system_conf "
        "deliberately returns nothing there, so a depend() that read this "
        "would silently see an empty value"
    )
