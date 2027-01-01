from __future__ import annotations

import inspect

import pytest

from api.core.database_keys import DatabaseKeys, Patterns

_MAC_NORMALISED = {
    "device_key": DatabaseKeys.DEVICE_PREFIX,
    "device_info_key": DatabaseKeys.DEVICE_INFO_PREFIX,
    "device_session_key": DatabaseKeys.DEVICE_SESSION_PREFIX,
    "dhcp_lease_key": DatabaseKeys.DHCP_LEASE_PREFIX,
    "active_user_session_key": DatabaseKeys.ACTIVE_USER_SESSION_PREFIX,
    "nmap_scan_key": DatabaseKeys.NMAP_SCAN_PREFIX,
}

_LOWERCASED = {
    "username_index_key",
    "email_index_key",
    "connection_rule_by_device_key",
    "connection_rule_by_scope_ip_key",
    "traffic_dest_index_key",
    "traffic_flow_hours_key",
    "traffic_dest_novelty_key",
}

_SUFFIXED = {"traffic_dest_novelty_key": ":novelty"}

_UNGUARDED = {
    "device_auth_log_key",
    "traffic_dest_novelty_key",
    "traffic_dest_index_key",
    "traffic_flow_hours_key",
    "user_session_policy_pattern",
}


def _single_arg_builders():
    out = []
    for name, member in vars(DatabaseKeys).items():
        if not isinstance(member, staticmethod) or not name.endswith("_key"):
            continue
        params = inspect.signature(member.__func__).parameters
        if len(params) == 1 and name not in _MAC_NORMALISED:
            if name == "normalize_mac_for_key":
                continue
            out.append(name)
    return sorted(out)


@pytest.mark.parametrize("name", _single_arg_builders())
def test_single_arg_builder_appends_identifier(name):
    builder = getattr(DatabaseKeys, name)
    key = builder("Ident-1")
    expected_tail = "ident-1" if name in _LOWERCASED else "Ident-1"
    suffix = _SUFFIXED.get(name, "")
    assert key.endswith(expected_tail + suffix)
    assert key != expected_tail
    if name not in _UNGUARDED:
        with pytest.raises(ValueError, match="cannot be empty"):
            builder("")


@pytest.mark.parametrize("name,prefix", sorted(_MAC_NORMALISED.items()))
def test_mac_builders_normalise(name, prefix):
    builder = getattr(DatabaseKeys, name)
    assert builder("AA-BB-CC-DD-EE-FF") == f"{prefix}aa:bb:cc:dd:ee:ff"
    with pytest.raises(ValueError):
        builder("")
    with pytest.raises(ValueError):
        builder("not-a-mac")


def test_normalize_mac_for_key():
    assert DatabaseKeys.normalize_mac_for_key("AA:BB:CC:DD:EE:FF") == (
        "aa:bb:cc:dd:ee:ff"
    )
    with pytest.raises(ValueError, match="cannot be empty"):
        DatabaseKeys.normalize_mac_for_key("")
    with pytest.raises(ValueError, match="Invalid MAC"):
        DatabaseKeys.normalize_mac_for_key("zz:zz")


def test_multi_arg_builders():
    assert DatabaseKeys.traffic_dest_key("AB", "1.2.3.4") == "traffic:dest:ab:1.2.3.4"
    assert DatabaseKeys.traffic_series_key("AB", 60.0) == "traffic:dest:ab:ts:60"
    assert DatabaseKeys.traffic_flow_key("AB", "h", 7) == "traffic:flow:ab:h:7"
    assert DatabaseKeys.traffic_flow_index_key("AB", 7) == "traffic:flow:index:ab:7"
    assert DatabaseKeys.dns_category_domains_key("ads", "s1") == (
        "dns:category_domains:ads:s1"
    )
    with pytest.raises(ValueError, match="Category"):
        DatabaseKeys.dns_category_domains_key("", "s1")
    with pytest.raises(ValueError, match="Source"):
        DatabaseKeys.dns_category_domains_key("ads", "")
    assert DatabaseKeys.dns_settings_key() == "dns:settings"


def test_user_session_policy_keys():
    assert DatabaseKeys.user_session_policy_key("bob", None) == (
        "user_session_policy:bob:__any__"
    )
    assert DatabaseKeys.user_session_policy_key("bob", "AA:BB:CC:DD:EE:FF") == (
        "user_session_policy:bob:aa:bb:cc:dd:ee:ff"
    )
    with pytest.raises(ValueError):
        DatabaseKeys.user_session_policy_key("", None)
    assert DatabaseKeys.user_session_policy_pattern("bob") == (
        "user_session_policy:bob:*"
    )
    assert DatabaseKeys.user_session_policy_pattern() == "user_session_policy:*"


def test_patterns_alias_and_prefix_consistency():
    assert Patterns is DatabaseKeys.Patterns
    assert Patterns.ALL_USERS == DatabaseKeys.USERS_PREFIX + "*"
    assert Patterns.ALL_NMAP_SCANS == DatabaseKeys.NMAP_SCAN_PREFIX + "*"
    assert Patterns.ALL_ROLE_MEMBERS == DatabaseKeys.ROLE_MEMBERS_PREFIX + "*"


def test_user_key_by_uuid():
    assert DatabaseKeys.user_key_by_uuid("u-1") == "users:u-1"
    with pytest.raises(ValueError, match="User UUID cannot be empty"):
        DatabaseKeys.user_key_by_uuid("")
