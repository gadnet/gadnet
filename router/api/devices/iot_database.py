#!/usr/bin/env python3

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger


@dataclass
class IoTDevice:

    brand: str
    model: str
    category: str
    patterns: list[str]
    mac_oui: list[str]
    risk_level: str
    confidence: float = 0.0


@dataclass
class DeviceMatch:

    device: IoTDevice
    match_type: str
    confidence: float
    details: dict[str, Any] = field(default_factory=dict)


CATEGORY_DEVICE_TYPES: dict[str, str] = {
    "smart_speakers": "speaker",
    "security_cameras": "camera",
    "smart_lighting": "iot",
    "smart_thermostats": "iot",
    "smart_locks": "iot",
    "smart_plugs_switches": "iot",
    "entertainment": "media",
    "smart_appliances": "iot",
    "home_assistants": "hub",
    "sensors": "sensor",
    "garage_access": "iot",
    "industrial_iot": "iot",
    "matter_thread": "hub",
    "printers": "printer",
}

_TOKEN_MIN_PREFIX_LEN = 5
_TOKEN_SPLIT = re.compile(r"[-_.\s]+")


def _hostname_tokens(hostname: str) -> list[str]:
    return [t for t in _TOKEN_SPLIT.split(hostname.lower()) if t]


def _token_matches(kw: str, token: str) -> bool:
    if len(kw) < _TOKEN_MIN_PREFIX_LEN:
        return token == kw
    return token.startswith(kw)


def keyword_names_hostname(keyword: str, tokens: list[str]) -> bool:
    kw_tokens = _hostname_tokens(keyword)
    if not kw_tokens:
        return False
    head, last = kw_tokens[:-1], kw_tokens[-1]
    for i in range(len(tokens) - len(kw_tokens) + 1):
        if tokens[i : i + len(head)] == head and _token_matches(
            last, tokens[i + len(head)]
        ):
            return True
    return False


def _is_locally_administered(mac_clean: str) -> bool:
    try:
        return bool(int(mac_clean[0:2], 16) & 0x02)
    except ValueError:
        return False


_pattern_cache: dict[str, tuple[Any, "IoTDevice"]] = {}
_pattern_cache_hash: str | None = None


class IoTDatabase:

    def __init__(self):
        self.devices: dict[str, list[IoTDevice]] = {}
        self.mac_vendors: dict[str, str] = {}
        self.oui_vendors: dict[str, str] = {}
        self.security_profiles: dict[str, dict] = {}
        self.vendor_type_overrides: dict[str, str] = {}
        self.hostname_brand_patterns: dict[str, str] = {}
        self.nic_is_device_vendor: set[str] = set()
        self.external_nic_vendors: set[str] = set()
        self.os_brand_keywords: dict[str, str] = {}
        self._load_database()
        self._compile_patterns()

    def _load_database(self):
        try:
            db_path = Path(__file__).parent.parent / "data" / "iot_devices.json"

            with open(db_path, encoding="utf-8") as f:
                data = json.load(f)

            for category_key, category_data in data["categories"].items():
                devices = []
                risk_level = category_data.get("risk_level", "medium")

                for device_data in category_data["devices"]:
                    device = IoTDevice(
                        brand=device_data["brand"],
                        model=device_data["model"],
                        category=category_key,
                        patterns=device_data.get("patterns", []),
                        mac_oui=device_data.get("mac_oui", []),
                        risk_level=risk_level,
                    )
                    devices.append(device)

                self.devices[category_key] = devices

            self.mac_vendors = {
                k: v
                for k, v in data.get("mac_vendors", {}).items()
                if not k.startswith("_")
            }

            self.security_profiles = data.get("security_profiles", {})

            self.vendor_type_overrides = {
                k: v
                for k, v in data.get("vendor_type_overrides", {}).items()
                if not k.startswith("_")
            }

            self.hostname_brand_patterns = {
                k: v
                for k, v in data.get("hostname_brand_patterns", {}).items()
                if not k.startswith("_")
            }

            self.nic_is_device_vendor = set(data.get("nic_is_device_vendor", []))

            self.external_nic_vendors = set(data.get("external_nic_vendors", []))

            self.os_brand_keywords: dict[str, str] = {
                k: v
                for k, v in data.get("os_brand_keywords", {}).items()
                if not k.startswith("_")
            }

            oui_path = Path(__file__).parent.parent / "data" / "oui_vendors.json"
            if oui_path.exists():
                with open(oui_path, encoding="utf-8") as oui_f:
                    oui_data = json.load(oui_f)
                self.oui_vendors = {
                    k: v for k, v in oui_data.items() if not k.startswith("_")
                }
                get_module_logger(__name__).info(
                    f"Loaded {len(self.oui_vendors)} IEEE OUI vendor entries"
                )

            get_module_logger(__name__).info(
                f"Loaded {sum(len(devs) for devs in self.devices.values())} IoT devices from database"
            )

        except FileNotFoundError:
            get_module_logger(__name__).error(f"IoT database file not found: {db_path}")
            self.devices = {}
            self.mac_vendors = {}
            self.security_profiles = {}
        except json.JSONDecodeError as e:
            get_module_logger(__name__).error(f"IoT database JSON is malformed: {e}")
            self.devices = {}
            self.mac_vendors = {}
            self.security_profiles = {}
        except (KeyError, TypeError) as e:
            get_module_logger(__name__).error(f"IoT database schema mismatch: {e}")
            self.devices = {}
            self.mac_vendors = {}
            self.security_profiles = {}

    def _compile_patterns(self):
        global _pattern_cache, _pattern_cache_hash

        data_str = json.dumps(
            {
                cat: [d.brand + d.model for d in devs]
                for cat, devs in self.devices.items()
            },
            sort_keys=True,
        )
        current_hash = hashlib.md5(data_str.encode(), usedforsecurity=False).hexdigest()

        if _pattern_cache_hash == current_hash and _pattern_cache:
            self.compiled_patterns = _pattern_cache
            return

        self.compiled_patterns = {}
        self._oui_index: dict[str, list[IoTDevice]] = {}
        self._brand_index: dict[str, list[IoTDevice]] = {}
        self._compiled_patterns_by_device: dict[tuple[str, str], list[re.Pattern]] = {}

        for _, devices in self.devices.items():
            for device in devices:
                for oui in device.mac_oui:
                    oui_key = oui.upper()
                    self._oui_index.setdefault(oui_key, []).append(device)
                self._brand_index.setdefault(device.brand.lower(), []).append(device)

                device_key = (device.brand, device.model)
                per_device_compiled: list[re.Pattern] = []
                brand_token = re.sub(r"[^a-z0-9]", "", device.brand.lower())
                for pattern in device.patterns:
                    tail = (
                        r"[a-z0-9]*"
                        if len(pattern) >= _TOKEN_MIN_PREFIX_LEN
                        and pattern.lower() == brand_token
                        else ""
                    )
                    regex_pattern = re.compile(
                        rf"(?:^|[\s\-_\.])({re.escape(pattern)}){tail}(?:[\s\-_\.]|$)",
                        re.IGNORECASE,
                    )

                    key = f"{device.brand}:{device.model}:{pattern}"
                    self.compiled_patterns[key] = (regex_pattern, device)
                    per_device_compiled.append(
                        re.compile(re.escape(pattern), re.IGNORECASE)
                    )
                if per_device_compiled:
                    self._compiled_patterns_by_device[device_key] = per_device_compiled

        _pattern_cache = self.compiled_patterns
        _pattern_cache_hash = current_hash

    def identify_device(
        self,
        hostname: str | None = None,
        mac_address: str | None = None,
        mdns_name: str | None = None,
        user_agent: str | None = None,
    ) -> DeviceMatch | None:
        matches = []

        if hostname:
            hostname_matches = self._match_hostname(hostname)
            matches.extend(hostname_matches)

        if mac_address:
            mac_matches = self._match_mac_oui(mac_address)
            matches.extend(mac_matches)

        if mdns_name:
            mdns_matches = self._match_mdns(mdns_name)
            matches.extend(mdns_matches)

        if user_agent:
            ua_matches = self._match_user_agent(user_agent)
            matches.extend(ua_matches)

        if matches:
            return max(matches, key=lambda m: m.confidence)

        return None

    def _match_hostname(self, hostname: str) -> list[DeviceMatch]:
        matches = []
        hostname_lower = hostname.lower()

        for _, (pattern, device) in self.compiled_patterns.items():
            if pattern.search(hostname_lower):
                confidence = self._calculate_hostname_confidence(
                    hostname_lower, pattern, device
                )

                match = DeviceMatch(
                    device=device,
                    match_type="hostname",
                    confidence=confidence,
                    details={"hostname": hostname, "matched_pattern": pattern.pattern},
                )
                matches.append(match)

        return matches

    def _match_mac_oui(self, mac_address: str) -> list[DeviceMatch]:
        matches = []

        mac_clean = mac_address.upper().replace(":", "").replace("-", "")
        if len(mac_clean) < 6:
            return matches

        mac_oui = f"{mac_clean[0:2]}:{mac_clean[2:4]}:{mac_clean[4:6]}"

        candidates = self._oui_index.get(mac_oui, ())
        ambiguous = len({d.category for d in candidates}) > 1
        for device in candidates:
            confidence = 0.5 if ambiguous else 0.85

            vendor = self.mac_vendors.get(mac_oui, "")
            if not ambiguous and vendor and device.brand.lower() in vendor.lower():
                confidence = 0.95

            match = DeviceMatch(
                device=device,
                match_type="mac_oui",
                confidence=confidence,
                details={
                    "mac_address": mac_address,
                    "mac_oui": mac_oui,
                    "vendor": vendor,
                },
            )
            matches.append(match)

        return matches

    def _match_mdns(self, mdns_name: str) -> list[DeviceMatch]:
        label = mdns_name.strip().rstrip(".")
        if label.lower().endswith(".local"):
            label = label[: -len(".local")]
        matches = [
            DeviceMatch(
                device=m.device,
                match_type="mdns",
                confidence=m.confidence,
                details={"mdns_name": mdns_name, **m.details},
            )
            for m in self._match_hostname(label)
        ]
        if matches:
            return matches

        mdns_lower = label.lower()
        mdns_keywords = {
            "philips-hue": ["hue", "philips"],
            "google-home": ["googlecast", "google-home", "nest"],
            "amazon-echo": ["echo", "alexa", "amazon"],
            "apple-tv": ["apple-tv", "appletv"],
            "roku": ["roku"],
            "sonos": ["sonos"],
            "chromecast": ["chromecast", "googlecast"],
            "homebridge": ["homebridge"],
            "home-assistant": ["home-assistant", "hassio"],
        }
        for keywords in mdns_keywords.values():
            matched_keyword = next((kw for kw in keywords if kw in mdns_lower), None)
            if matched_keyword is None:
                continue
            family = [
                device
                for devices in self.devices.values()
                for device in devices
                if any(
                    kw in device.brand.lower() or kw in device.model.lower()
                    for kw in keywords
                )
            ]
            if family and len({d.category for d in family}) == 1:
                return [
                    DeviceMatch(
                        device=family[0],
                        match_type="mdns",
                        confidence=0.7,
                        details={
                            "mdns_name": mdns_name,
                            "matched_keyword": matched_keyword,
                        },
                    )
                ]
        return []

    def _match_user_agent(self, user_agent: str) -> list[DeviceMatch]:
        matches = []
        ua_lower = user_agent.lower()

        ua_patterns: dict[str, tuple[str, ...]] = {
            r"roku": ("roku",),
            r"smart-?tv|webos|tizen": ("smart tv", "webos", "tizen"),
            r"android.*tv|shield": ("android tv", "shield"),
            r"fire\s?tv|aftv": ("fire tv",),
            r"apple\s?tv": ("apple tv",),
            r"playstation": ("playstation",),
            r"xbox": ("xbox",),
        }

        for pattern, terms in ua_patterns.items():
            if re.search(pattern, ua_lower):
                for _, devices in self.devices.items():
                    for device in devices:
                        name = f"{device.brand} {device.model}".lower()
                        if any(term in name for term in terms):
                            confidence = 0.6

                            match = DeviceMatch(
                                device=device,
                                match_type="user_agent",
                                confidence=confidence,
                                details={
                                    "user_agent": user_agent,
                                    "matched_pattern": pattern,
                                },
                            )
                            matches.append(match)

        return matches

    def _calculate_hostname_confidence(
        self, hostname: str, pattern: re.Pattern, device: IoTDevice
    ) -> float:
        base_confidence = 0.5

        if device.brand.lower() in hostname:
            base_confidence += 0.2

        if device.model.lower().replace(" ", "-") in hostname:
            base_confidence += 0.15

        pattern_matches = 0
        compiled = self._compiled_patterns_by_device.get(
            (device.brand, device.model), ()
        )
        if compiled:
            for compiled_pat in compiled:
                if compiled_pat.search(hostname):
                    pattern_matches += 1
        else:
            for p in device.patterns:
                if p.lower() in hostname:
                    pattern_matches += 1
        if pattern_matches > 1:
            base_confidence += 0.1 * (pattern_matches - 1)

        if len(hostname) > 15 and "-" in hostname:
            base_confidence += 0.05

        return min(base_confidence, 0.95)

    def get_vendor_by_mac(self, mac_address: str) -> str | None:
        mac_clean = mac_address.upper().replace(":", "").replace("-", "")
        if len(mac_clean) < 6:
            return None

        mac_oui = f"{mac_clean[0:2]}:{mac_clean[2:4]}:{mac_clean[4:6]}"
        vendor = self.mac_vendors.get(mac_oui)
        if vendor:
            return vendor
        if _is_locally_administered(mac_clean):
            return None
        return self.oui_vendors.get(mac_oui)

    def get_brand_from_hostname(self, hostname: str) -> str | None:
        if not hostname or hostname == "unknown":
            return None
        tokens = _hostname_tokens(hostname)
        for keyword, brand in self.hostname_brand_patterns.items():
            if keyword_names_hostname(keyword, tokens):
                return brand
        return None

    def get_brand_from_os(self, os_string: str) -> str | None:
        if not os_string:
            return None
        os_lower = os_string.lower()
        for keyword, brand in self.os_brand_keywords.items():
            if keyword in os_lower:
                return brand
        return None

    def is_nic_device_vendor(self, vendor: str) -> bool:
        return vendor in self.nic_is_device_vendor

    def is_external_nic_vendor(self, vendor: str) -> bool:
        return vendor in self.external_nic_vendors

    def get_vendor_device_type(self, vendor_name: str) -> str | None:
        if not vendor_name:
            return None

        if vendor_name in self.vendor_type_overrides:
            return self.vendor_type_overrides[vendor_name]

        vendor_lower = vendor_name.lower()
        for override_vendor, override_type in self.vendor_type_overrides.items():
            override_lower = override_vendor.lower()
            if override_lower == vendor_lower:
                return override_type
            if len(vendor_lower) >= 3 and len(override_lower) >= 3:
                if override_lower in vendor_lower or vendor_lower in override_lower:
                    haystack = (
                        vendor_lower
                        if override_lower in vendor_lower
                        else override_lower
                    )
                    needle = (
                        override_lower
                        if override_lower in vendor_lower
                        else vendor_lower
                    )
                    idx = haystack.find(needle)
                    before_ok = idx == 0 or haystack[idx - 1] in " /-_("
                    after_idx = idx + len(needle)
                    after_ok = (
                        after_idx >= len(haystack) or haystack[after_idx] in " /-_)"
                    )
                    if before_ok and after_ok:
                        return override_type

        matched_types: set[str] = set()
        for category, devices in self.devices.items():
            device_type = CATEGORY_DEVICE_TYPES.get(category)
            if not device_type:
                continue
            for device in devices:
                brand_lower = device.brand.lower()
                if brand_lower == vendor_lower:
                    matched_types.add(device_type)
                    break
                if len(brand_lower) >= 3 and len(vendor_lower) >= 3:
                    if brand_lower in vendor_lower or vendor_lower in brand_lower:
                        haystack = (
                            vendor_lower if brand_lower in vendor_lower else brand_lower
                        )
                        needle = (
                            brand_lower if brand_lower in vendor_lower else vendor_lower
                        )
                        idx = haystack.find(needle)
                        before_ok = idx == 0 or haystack[idx - 1] in " /-_("
                        after_idx = idx + len(needle)
                        after_ok = (
                            after_idx >= len(haystack) or haystack[after_idx] in " /-_)"
                        )
                        if before_ok and after_ok:
                            matched_types.add(device_type)
                            break

        if len(matched_types) == 1:
            return matched_types.pop()

        return None

    def search_devices(self, query: str) -> list[IoTDevice]:
        results = []
        query_lower = query.lower()

        for category, devices in self.devices.items():
            for device in devices:
                if (
                    query_lower in device.brand.lower()
                    or query_lower in device.model.lower()
                    or query_lower in category
                ):
                    results.append(device)

        return results

    def get_statistics(self) -> dict[str, Any]:
        total_devices = sum(len(devs) for devs in self.devices.values())

        return {
            "total_devices": total_devices,
            "categories": len(self.devices),
            "brands": len(set(d.brand for devs in self.devices.values() for d in devs)),
            "mac_vendors": len(self.mac_vendors),
            "devices_by_category": {
                cat: len(devs) for cat, devs in self.devices.items()
            },
            "devices_by_risk": {
                "low": sum(
                    1
                    for devs in self.devices.values()
                    for d in devs
                    if d.risk_level == "low"
                ),
                "medium": sum(
                    1
                    for devs in self.devices.values()
                    for d in devs
                    if d.risk_level == "medium"
                ),
                "high": sum(
                    1
                    for devs in self.devices.values()
                    for d in devs
                    if d.risk_level == "high"
                ),
            },
        }


iot_database = IoTDatabase()
