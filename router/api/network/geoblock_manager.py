#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import csv
import hashlib
import ipaddress
import os
import re
import time

from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_IPSET_PREFIX = "G_GEO_"

_MIN_PREFIXLEN_V4 = 8
_MIN_PREFIXLEN_V6 = 16

_MAX_CIDRS_PER_COUNTRY = 1_500_000


def _coverage_signature(networks) -> str:
    ranges = []
    for value in networks:
        if "-" in value:
            first, last = value.split("-", 1)
            ranges.append(
                (int(ipaddress.ip_address(first)), int(ipaddress.ip_address(last)))
            )
        else:
            net = ipaddress.ip_network(value, strict=False)
            ranges.append((int(net.network_address), int(net.broadcast_address)))
    merged = []
    for first, last in sorted(ranges):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], last))
        else:
            merged.append((first, last))
    return hashlib.sha256(repr(merged).encode("ascii")).hexdigest()


def _is_blockable_public_network(net) -> bool:
    if net.prefixlen == 0:
        return False
    floor = _MIN_PREFIXLEN_V6 if net.version == 6 else _MIN_PREFIXLEN_V4
    if net.prefixlen < floor:
        return False
    try:
        return bool(net.is_global)
    except AttributeError:  # pragma: no cover
        return not (
            net.is_private
            or net.is_loopback
            or net.is_link_local
            or net.is_multicast
            or net.is_reserved
            or net.is_unspecified
        )


def _ipset_name(cc: str, is_v6: bool) -> str:
    fam = "V6" if is_v6 else "V4"
    return f"{_IPSET_PREFIX}{cc.upper()}_{fam}"


def _normalize_countries(raw: str) -> list[str]:
    seen: list[str] = []
    for tok in raw.split(","):
        cc = tok.strip().upper()
        if len(cc) == 2 and cc.isalpha() and cc not in seen:
            seen.append(cc)
    return seen


def country_directions() -> dict[str, str]:
    from ..core.config import _get_system_value

    result = {}
    for entry in str(_get_system_value("GEOBLOCK_COUNTRY_DIRECTIONS", "")).split(","):
        code, _, direction = entry.partition(":")
        if (
            len(code) == 2
            and code.isascii()
            and code.isalpha()
            and direction in ("dst", "src", "both", "none")
        ):
            result[code.upper()] = direction
    return result


class GeoBlockManager:

    def __init__(self) -> None:
        self._geoname_to_iso: dict[str, str] | None = None
        self.configuration_lock = asyncio.Lock()
        self.operation_lock = asyncio.Lock()
        self.last_apply: dict | None = None
        self._expected_rules: set[tuple[str, str, str]] | None = None
        self._empty_countries: set[str] = set()
        self._expected_sets: dict[tuple[str, str], str] = {}

    def _policy(self, wanted: list[str]) -> list[tuple[str, list[str], list[str]]]:
        locations = self._load_locations()
        if not locations:
            raise ValueError("No valid country locations")
        cfg = self._cfg()
        grouped: dict[str, list[list[str]]] = {cc: [[], []] for cc in wanted}
        for index, path in enumerate(
            (cfg.GEOBLOCK_BLOCKS_V4_CSV_PATH, cfg.GEOBLOCK_BLOCKS_V6_CSV_PATH)
        ):
            if not os.path.exists(path):
                continue
            with open(path, newline="", encoding="utf-8") as fh:
                reader = csv.DictReader(fh)
                if not {"network", "geoname_id"}.issubset(reader.fieldnames or []):
                    raise ValueError("Invalid country Blocks CSV header")
                for row in reader:
                    codes = {
                        locations.get((row.get(key) or "").strip())
                        for key in ("geoname_id", "registered_country_geoname_id")
                    }
                    codes.intersection_update(grouped)
                    if not codes:
                        continue
                    try:
                        net = ipaddress.ip_network(
                            (row.get("network") or "").strip(), strict=False
                        )
                    except ValueError:
                        continue
                    if net.version != (
                        6 if index else 4
                    ) or not _is_blockable_public_network(net):
                        continue
                    cidr = str(net)
                    for cc in codes:
                        target = grouped[cc][index]
                        if len(target) >= _MAX_CIDRS_PER_COUNTRY:
                            raise ValueError(f"Too many prefixes for {cc}")
                        target.append(cidr)
        known = set(locations.values())
        for cc in wanted:
            if cc not in known:
                raise ValueError(f"Country {cc} is missing from the locations database")
        policy = [
            (cc, families[0], families[1])
            for cc, families in grouped.items()
            if any(families)
        ]
        if not policy:
            raise ValueError("No valid country prefixes")
        return policy

    def _cfg(self):
        from ..core.config import get_config

        return get_config().network

    def csvs_available(self) -> bool:
        cfg = self._cfg()
        return os.path.exists(cfg.GEOBLOCK_LOCATIONS_CSV_PATH) and (
            os.path.exists(cfg.GEOBLOCK_BLOCKS_V4_CSV_PATH)
            or os.path.exists(cfg.GEOBLOCK_BLOCKS_V6_CSV_PATH)
        )

    def _load_locations(self) -> dict[str, str]:
        if self._geoname_to_iso is not None:
            return self._geoname_to_iso
        mapping: dict[str, str] = {}
        path = self._cfg().GEOBLOCK_LOCATIONS_CSV_PATH
        try:
            with open(path, newline="", encoding="utf-8") as fh:
                reader = csv.DictReader(fh)
                for row in reader:
                    gid = (row.get("geoname_id") or "").strip()
                    iso = (row.get("country_iso_code") or "").strip().upper()
                    if gid and len(iso) == 2 and iso.isalpha():
                        mapping[gid] = iso
        except FileNotFoundError:
            _logger.warning("geoblock: locations CSV not found at %s", path)
        except (OSError, csv.Error) as e:
            _logger.error("geoblock: failed to parse locations CSV %s: %s", path, e)
        self._geoname_to_iso = mapping
        return mapping

    @staticmethod
    def geoblock_rules_nft(
        built: list[tuple[str, bool, bool]],
        direction: str,
        overrides: dict[str, str] | None = None,
    ) -> list[str]:
        from .netfilter.expr import comment

        rules: list[str] = []
        for cc, v4, v6 in built:
            selected = (overrides or {}).get(cc, direction)
            dirs = [d for d in ("dst", "src") if selected in (d, "both")]
            for d in dirs:
                field = "daddr" if d == "dst" else "saddr"
                for loaded, kw, is_v6 in ((v4, "ip", False), (v6, "ip6", True)):
                    if not loaded:
                        continue
                    rules.append(
                        f"{kw} {field} @{_ipset_name(cc, is_v6)} counter drop "
                        f"{comment(f'gadnet:geoblock:{cc}:{d}')}"
                    )
        return rules

    async def apply_geoblock(
        self, countries: list[str] | None = None, *, admin_configured: bool = True
    ) -> dict:
        async with self.operation_lock:
            try:
                result = await self._apply_geoblock(countries, admin_configured)
            except Exception as exc:
                _logger.exception("geoblock: policy update failed")
                result = {
                    "applied": False,
                    "reason": "apply_failed",
                    "countries": [],
                    "error": str(exc),
                }
            self.last_apply = result
            return result

    async def _apply_geoblock(self, countries, admin_configured) -> dict:
        cfg = self._cfg()
        direction = cfg.GEOBLOCK_DIRECTION
        overrides = country_directions()
        wanted = (
            _normalize_countries(cfg.GEOBLOCK_COUNTRIES)
            if countries is None
            else _normalize_countries(",".join(countries))
        )

        if not admin_configured:
            _logger.info("geoblock: Stage 1 (no admin) — enforcement skipped")
            return {"applied": False, "reason": "stage1", "countries": []}
        wanted = [cc for cc in wanted if overrides.get(cc, direction) != "none"]
        if not cfg.GEOBLOCK_ENABLED or not wanted:
            if not await self.remove_geoblock():
                raise RuntimeError("Could not remove geo-blocking rules")
            self._expected_rules = set()
            self._expected_sets = {}
            self._empty_countries = set()
            return {"applied": False, "reason": "disabled_or_empty", "countries": []}
        if not self.csvs_available():
            return {
                "applied": False,
                "reason": "csv_missing",
                "countries": [],
                "error": "GeoLite2 country CSV files are missing",
            }

        policy = await asyncio.to_thread(self._policy, wanted)
        loaded = [(cc, bool(v4), bool(v6)) for cc, v4, v6 in policy]
        built = [cc for cc, _v4, _v6 in loaded]
        expected = {
            (cc, family, flow)
            for cc, v4, v6 in loaded
            for family, present in (("ipv4", v4), ("ipv6", v6))
            if present
            for flow in ("dst", "src")
            if overrides.get(cc, direction) in (flow, "both")
        }
        expected_sets = await asyncio.to_thread(
            lambda: {
                (cc, family): _coverage_signature(cidrs)
                for cc, v4, v6 in policy
                for family, cidrs in (("ipv4", v4), ("ipv6", v6))
                if cidrs
            }
        )
        if self._expected_rules:
            for cc, family, _flow in self._expected_rules:
                if cc in wanted and not any(
                    c == cc and f == family for c, f, _ in expected
                ):
                    raise ValueError(
                        f"Country prefixes disappeared for {cc} ({family})"
                    )

        from .netfilter import names, nft

        script = nft.NftScript()
        for cc, v4, v6 in policy:
            for is_v6, cidrs in ((False, v4), (True, v6)):
                if cidrs:
                    name = _ipset_name(cc, is_v6)
                    script.add_set(
                        name,
                        "ipv6_addr" if is_v6 else "ipv4_addr",
                        flags=("interval",),
                    ).flush_set(name)
                    script.add_elements(name, cidrs)
        await nft.replace_chain(
            names.GEOBLOCK,
            self.geoblock_rules_nft(loaded, direction, overrides),
            before=script,
        )

        self._expected_rules = expected
        self._expected_sets = expected_sets
        self._empty_countries = set(wanted) - set(built)
        _logger.info("geoblock: enforcing DROP for %s (%s)", ",".join(built), direction)
        return {"applied": True, "reason": "ok", "countries": built}

    async def remove_geoblock(self) -> bool:
        from .netfilter import names, nft

        try:
            await nft.flush_chain(names.GEOBLOCK)
            return True
        except Exception as e:
            _logger.warning("geoblock: nft teardown raised: %s", e)
            return False

    @staticmethod
    def _rule_identity(name: str, family: str, flow: str) -> tuple[str, str, str]:
        match = re.fullmatch(r"G_GEO_([A-Z]{2})_V([46])(?:_[a-f0-9]{8})?", name)
        if not match or family != ("ipv6" if match[2] == "6" else "ipv4"):
            raise ValueError("Unrecognized geo-blocking set")
        return match[1], family, flow

    async def firewall_status(self) -> dict:
        async with self.operation_lock:
            try:
                rules, hooked = await self._nft_status()
                backend = "nftables"
                actual = {(r["country"], r["family"], r["direction"]) for r in rules}
                cfg = self._cfg()
                overrides = country_directions()
                desired = {
                    (cc, flow)
                    for cc in _normalize_countries(cfg.GEOBLOCK_COUNTRIES)
                    if cc not in self._empty_countries
                    for flow in ("dst", "src")
                    if cfg.GEOBLOCK_ENABLED
                    and overrides.get(cc, cfg.GEOBLOCK_DIRECTION) in (flow, "both")
                }
                effective = [
                    r
                    for r in rules
                    if hooked.get(r["family"], False) and r["prefixes"] > 0
                ]
                matches = {(r["country"], r["direction"]) for r in effective} == desired
                if self._expected_rules is not None:
                    matches = matches and actual == self._expected_rules
                matches = matches and len(effective) == len(rules)
                matches = matches and all(r["ranges_match"] is not False for r in rules)
                if desired and self._expected_rules is None:
                    matches = False
                if self.last_apply and self.last_apply.get("error"):
                    matches = False
                return {
                    "available": True,
                    "backend": backend,
                    "active": bool(effective),
                    "matches_config": matches,
                    "rules": rules,
                    "hooked": hooked,
                    "packets": sum(r["packets"] for r in rules),
                    "bytes": sum(r["bytes"] for r in rules),
                    "unmapped_countries": sorted(self._empty_countries),
                    "checked_at": time.time(),
                    "error": (self.last_apply or {}).get("error"),
                }
            except Exception as exc:
                _logger.warning("geoblock: cannot read firewall state: %s", exc)
                return {
                    "available": False,
                    "active": None,
                    "matches_config": False,
                    "rules": [],
                    "packets": None,
                    "bytes": None,
                    "error": str(exc),
                }

    async def _nft_status(self) -> tuple[list[dict], dict[str, bool]]:
        from .netfilter import names, nft

        forward = await nft.list_chain("forward")
        hook = next(
            (i for i, r in enumerate(forward) if r.verdict == f"jump {names.GEOBLOCK}"),
            None,
        )
        early = set(
            names.FORWARD_DISPATCH[: names.FORWARD_DISPATCH.index(names.GEOBLOCK)]
        )
        hooked = hook is not None and all(
            r.verdict.startswith("jump ") and r.verdict[5:] in early
            for r in forward[:hook]
        )
        result = []
        sizes = {}
        signatures = {}
        for rule in await nft.list_chain(names.GEOBLOCK):
            if rule.verdict != "drop":
                raise ValueError("Unexpected rule in geo-blocking chain")
            matches = [
                e["match"] for e in rule.expr if isinstance(e, dict) and "match" in e
            ]
            if len(matches) != 1:
                raise ValueError("Unexpected geo-blocking match")
            match = matches[0]
            payload = match.get("left", {}).get("payload", {})
            family = {"ip": "ipv4", "ip6": "ipv6"}.get(payload.get("protocol"))
            flow = {"saddr": "src", "daddr": "dst"}.get(payload.get("field"))
            right = match.get("right")
            if (
                match.get("op") not in ("==", "in")
                or not flow
                or not family
                or not isinstance(right, str)
                or not right.startswith("@")
            ):
                raise ValueError("Unexpected geo-blocking expression")
            name = right[1:]
            cc, _, _ = self._rule_identity(name, family, flow)
            if name not in sizes:
                info = await nft.list_set(name)
                if info is None:
                    raise ValueError(f"Missing geo-blocking set {name}")
                if info.type != ("ipv6_addr" if family == "ipv6" else "ipv4_addr"):
                    raise ValueError(f"Invalid geo-blocking set type {name}")
                sizes[name] = len(info.elements)
                signatures[name] = await asyncio.to_thread(
                    _coverage_signature, nft.element_values(info)
                )
            result.append(
                {
                    "country": cc,
                    "family": family,
                    "direction": flow,
                    "prefixes": sizes[name],
                    "packets": rule.packets,
                    "bytes": rule.bytes,
                    "ranges_match": (
                        signatures[name] == self._expected_sets[(cc, family)]
                        if (cc, family) in self._expected_sets
                        else None
                    ),
                }
            )
        return result, {"ipv4": hooked, "ipv6": hooked}

    def invalidate_cache(self) -> None:
        self._geoname_to_iso = None


geoblock_manager = GeoBlockManager()

__all__ = ["GeoBlockManager", "geoblock_manager"]
