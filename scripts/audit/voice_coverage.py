#!/usr/bin/env python3
"""Compare installed assistant code and routes with the published coverage map."""

from __future__ import annotations

import argparse
import asyncio
import gc
import gzip
import json
import logging
import os
import re
import socket
import stat
import subprocess
import sys
import tarfile
import zlib
from collections import Counter
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from hashlib import file_digest, sha256
from ipaddress import IPv4Address, IPv6Address, ip_address
from math import isfinite
from pathlib import Path, PurePosixPath
from statistics import median, quantiles
from time import perf_counter
from typing import TYPE_CHECKING, Any, NotRequired, TypedDict, get_args
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit
from uuid import UUID, uuid4

if TYPE_CHECKING:
    import psutil
    from fastapi import Request

    from api.admin.voice.assistant_context import Inventory
    from api.auth.models import User
    from api.core.route_inventory import RouteEntry
    from api.network.dns_filter.models import CustomListAssignment

_LANGUAGES = ("pl", "en")
_LISTENERS = ("main", "captive", "household", "relay")
_ASSISTANT = Path("router/api/admin/voice")
_CATALOG = Path("router/locale/pl/LC_MESSAGES/messages.mo")
_BUNDLED_CATALOG = Path("api/.gadnet-locale/pl/LC_MESSAGES/messages.mo")
_PANEL_CONTROL_TEMPLATES = {
    "/admin/wifi": Path("router/api/templates/wifi.html"),
    "/admin/devices": Path("router/api/templates/devices.html"),
    "/admin/settings": Path("router/api/templates/admin_settings.html"),
    "/admin/dns-filter": Path("router/api/templates/dns_filter.html"),
}
_ADDITIONAL_RUNTIME_FILES = (
    Path("router/api/admin/models/responses.py"),
    Path("router/api/admin/routes/maintenance.py"),
    Path("router/api/admin/routes/smart_home.py"),
    Path("router/api/admin/routes/voice.py"),
    Path("router/api/auth/session/manager.py"),
    Path("router/api/auth/user_context/auth.py"),
    Path("router/api/browser/devtools.py"),
    Path("router/api/browser/store.py"),
    Path("router/api/cache/advanced_cache.py"),
    Path("router/api/core/database.py"),
    Path("router/api/core/route_inventory.py"),
    Path("router/api/infrastructure/persistence/encrypted_file_backend.py"),
    Path("router/api/infrastructure/system/privileged.py"),
    Path("router/api/monitoring/dashboard_health.py"),
    Path("router/api/monitoring/nft_state.py"),
    Path("router/api/network/dns_filter/_storage.py"),
    Path("router/api/network/dns_filter/category_manager.py"),
    Path("router/api/network/dns_filter/dnssec_probe.py"),
    Path("router/api/network/dns_filter/manager.py"),
    Path("router/api/network/reachability.py"),
    Path("router/api/network/zones/services/firewall_service.py"),
    Path("router/api/static/js/admin-dashboard-voice.js"),
    Path("router/api/static/js/admin-settings-page.js"),
    Path("router/api/static/js/anomaly-page.js"),
    Path("router/api/static/js/anomaly-workspace.js"),
    Path("router/api/static/js/browser-remote.js"),
    Path("router/api/static/js/devices-merge-proposals.js"),
    Path("router/api/static/js/voice-recorder.js"),
    Path("router/api/static/js/voice-recorder-worklet.js"),
    Path("router/api/updates/disk_space.py"),
    *_PANEL_CONTROL_TEMPLATES.values(),
    Path("scripts/lib/lbu-package-workspace.sh"),
    Path("scripts/security/gadnet-priv.sh"),
    Path("router/scripts/service/gadnet-update-apply.sh"),
    _CATALOG,
)


class AdminRouteRow(TypedDict):
    routes: list[tuple[str, str]]
    references: list[str]
    panel_links: NotRequired[list[str]]
    workflow: NotRequired[tuple[str, str]]
    explanation: NotRequired[str]
    read_only: NotRequired[bool]


_WORKFLOW_MARKER = re.compile(
    r"<!-- workflow: (assistant|dashboard|onboarding|observability|readiness) "
    r"(api(?:\.[a-z][a-z0-9_]*)+) -->"
)
_EXPLANATION_MARKER = re.compile(r"<!-- explanation: ([a-z0-9]+(?:-[a-z0-9]+)*) -->")


def documented_admin_rows(document: str) -> list[AdminRouteRow]:
    tables = re.findall(
        r"<!-- ([\w-]+-routes):start -->(.*?)<!-- \1:end -->",
        document,
        re.DOTALL,
    )
    rows: list[AdminRouteRow] = []
    for section, table in tables:
        for line in table.splitlines():
            if not line.startswith("| `"):
                continue
            paths, separator, explanation = line[2:].rstrip("| ").partition(" | ")
            routes = re.findall(r"`([A-Z]+) (/admin/api/[^`]*)`", paths)
            if not routes:
                continue
            if not separator or not explanation.strip():
                raise ValueError(
                    f"Incomplete administrative crosswalk row in {section}: {line}"
                )
            references = sorted(set(re.findall(r"`([a-z]+_[a-z0-9_]+)`", explanation)))
            panel_links = sorted(
                set(re.findall(r"\]\((/admin/[^\s)]+)\)", explanation))
            )
            row: AdminRouteRow = {
                "routes": routes,
                "references": references,
                "panel_links": panel_links,
            }
            if "<!-- workflow:" in explanation:
                markers = _WORKFLOW_MARKER.findall(explanation)
                if len(markers) != 1 or explanation.count("<!-- workflow:") != 1:
                    raise ValueError(
                        f"Invalid administrative workflow in {section}: {line}"
                    )
                row["workflow"] = markers[0]
            if "<!-- explanation:" in explanation:
                markers = _EXPLANATION_MARKER.findall(explanation)
                if len(markers) != 1 or explanation.count("<!-- explanation:") != 1:
                    raise ValueError(
                        f"Invalid assistant explanation in {section}: {line}"
                    )
                row["explanation"] = markers[0]
            if "<!-- read-only -->" in explanation:
                row["read_only"] = True
            rows.append(row)
    return rows


def documented_admin_routes(document: str) -> Counter[tuple[str, str]]:
    return Counter(
        route for row in documented_admin_rows(document) for route in row["routes"]
    )


def verify_admin_references(
    rows: list[AdminRouteRow], *, require_complete: bool = False
) -> dict[str, int]:
    from api.admin.voice.assistant_models import OPERATIONS, READ_OPERATIONS, DeviceView
    from api.admin.voice.knowledge import _ARTICLES
    from api.admin.voice.panel_guide import PANEL_DESTINATIONS

    operations = set(OPERATIONS)
    device_views = set(get_args(DeviceView))
    panel_paths = {_panel_path(destination.path) for destination in PANEL_DESTINATIONS}
    explanation_keys = [
        article.coverage_key for article in _ARTICLES if article.coverage_key
    ]
    if len(explanation_keys) != len(set(explanation_keys)):
        raise ValueError("Duplicate assistant explanation keys")
    uncovered: list[tuple[str, str]] = []
    counts = {
        "documented_rows": len(rows),
        "registrations_with_named_reads_or_device_views": 0,
        "non_get_registrations_with_only_read_references": 0,
        "non_get_registrations_marked_read_only": 0,
        "registrations_with_named_changes": 0,
        "registrations_without_named_operations_or_views": 0,
        "registrations_with_panel_guidance_only": 0,
        "registrations_with_explanation_only": 0,
        "get_registrations_with_explanation_only": 0,
        "registrations_without_named_operation_view_or_panel_guidance": 0,
        "get_registrations_without_named_operation_view_or_panel_guidance": 0,
    }
    for row in rows:
        references = set(row["references"])
        if unknown := references - operations - device_views:
            raise ValueError(
                f"Unknown assistant references {sorted(unknown)!r} for {row['routes']!r}"
            )
        links = set(row.get("panel_links", []))
        if unknown_links := links - panel_paths:
            raise ValueError(
                f"Unknown assistant panel destinations {sorted(unknown_links)!r} for {row['routes']!r}"
            )
        if not (references or links or row.get("explanation") or row.get("workflow")):
            uncovered.extend(row["routes"])
        registrations = len(row["routes"])
        if row.get("read_only"):
            if (
                not references
                or references - READ_OPERATIONS - device_views
                or links
                or "workflow" in row
                or "explanation" in row
                or any(method == "GET" for method, _ in row["routes"])
            ):
                raise ValueError(f"Invalid read-only annotation for {row['routes']!r}")
            counts["non_get_registrations_marked_read_only"] += registrations
        if key := row.get("explanation"):
            if key not in explanation_keys:
                raise ValueError(
                    f"Unknown assistant explanation {key!r} for {row['routes']!r}"
                )
            if references or links or "workflow" in row:
                raise ValueError(
                    f"Explanation overlaps other coverage for {row['routes']!r}"
                )
            counts["registrations_with_explanation_only"] += registrations
            counts["get_registrations_with_explanation_only"] += sum(
                method == "GET" for method, _ in row["routes"]
            )
        if references & (READ_OPERATIONS | device_views):
            counts["registrations_with_named_reads_or_device_views"] += registrations
            if not (
                references & (operations - READ_OPERATIONS)
                or links
                or row.get("read_only")
            ):
                counts["non_get_registrations_with_only_read_references"] += sum(
                    method != "GET" for method, _ in row["routes"]
                )
        if references & (operations - READ_OPERATIONS):
            counts["registrations_with_named_changes"] += registrations
        if not references:
            counts["registrations_without_named_operations_or_views"] += registrations
            if links:
                counts["registrations_with_panel_guidance_only"] += registrations
            else:
                counts[
                    "registrations_without_named_operation_view_or_panel_guidance"
                ] += registrations
                counts[
                    "get_registrations_without_named_operation_view_or_panel_guidance"
                ] += sum(method == "GET" for method, _ in row["routes"])
    if require_complete and uncovered:
        routes = ", ".join(f"{method} {path}" for method, path in sorted(uncovered))
        raise ValueError(f"Administrative routes without assistant coverage: {routes}")
    return counts


def verify_admin_workflows(
    entries: Iterable[RouteEntry], rows: list[AdminRouteRow]
) -> dict[str, Any]:
    owners: dict[tuple[str, str], set[str]] = {}
    for entry in entries:
        if entry.endpoint is None or not entry.path.startswith("/admin/api/"):
            continue
        for method in entry.methods or ("WEBSOCKET",):
            owners.setdefault((method, entry.path), set()).add(
                entry.endpoint.__module__
            )
    kinds: Counter[str] = Counter()
    reads = 0
    for row in rows:
        if "workflow" not in row:
            continue
        kind, owner = row["workflow"]
        if not _WORKFLOW_MARKER.fullmatch(f"<!-- workflow: {kind} {owner} -->"):
            raise ValueError(f"Invalid administrative workflow for {row['routes']!r}")
        if row["references"] or row.get("panel_links"):
            raise ValueError(
                f"Workflow accounting overlaps a command or panel link: {row['routes']!r}"
            )
        for method, path in row["routes"]:
            if owners.get((method, path)) != {owner}:
                raise ValueError(
                    f"Unexpected workflow owner for {method} {path}: expected {owner}"
                )
            kinds[kind] += 1
            reads += method == "GET"
    return {
        "registrations": kinds.total(),
        "get_registrations": reads,
        "by_kind": dict(kinds),
    }


def documented_listener_routes(
    document: str, surface: str
) -> Counter[tuple[str, str, str]]:
    _, start, rest = document.partition(f"<!-- listener-{surface}:start -->")
    section, end, _ = rest.partition(f"<!-- listener-{surface}:end -->")
    if not start or not end:
        raise ValueError(f"Missing listener section for {surface}")
    routes = Counter()
    for owner, block in re.findall(
        r"<summary><code>([\w.-]+)</code>[^\n]*\n.*?```text\n(.*?)\n```",
        section,
        re.DOTALL,
    ):
        for line in block.splitlines():
            method, path = line.split(maxsplit=1)
            routes[method, path, owner] += 1
    return routes


def registered_admin_routes(entries: Iterable[RouteEntry]) -> Counter[tuple[str, str]]:
    return Counter(
        (method, entry.path)
        for entry in entries
        if entry.path.startswith("/admin/api/") and entry.endpoint is not None
        for method in entry.methods or ("WEBSOCKET",)
    )


def registered_listener_routes(
    entries: Iterable[RouteEntry], surface: str
) -> Counter[tuple[str, str, str]]:
    return Counter(
        (
            method,
            entry.path,
            entry.endpoint.__module__ if entry.endpoint else "static-mount",
        )
        for entry in entries
        if surface != "main" or not entry.path.startswith("/admin/api/")
        for method in entry.methods or ("WEBSOCKET" if entry.endpoint else "MOUNT",)
    )


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def _workflow_digest(path: Path) -> str:
    with path.open("rb") as source:
        return _workflow_digest_stream(source)


def _workflow_digest_stream(source) -> str:
    digest = sha256()
    suffix = b""
    while chunk := source.read(1024 * 1024):
        data = suffix + chunk
        suffix = b"\r" if data.endswith(b"\r") else b""
        digest.update((data[:-1] if suffix else data).replace(b"\r\n", b"\n"))
    digest.update(suffix)
    return digest.hexdigest()


def _workflow_sources(rows: list[AdminRouteRow]) -> set[Path]:
    return {
        Path("router") / (workflow[1].replace(".", "/") + ".py")
        for row in rows
        if (workflow := row.get("workflow")) is not None
    }


def prepare(root: Path) -> dict:
    docs = root / "docs/design"
    admin = (docs / "voice-assistant-route-crosswalk.md").read_text(encoding="utf-8")
    listeners = (docs / "voice-assistant-listener-crosswalk.md").read_text(
        encoding="utf-8"
    )
    dashboard = subprocess.run(
        ["node", "tests/js/dashboard_voice_harness.cjs", "--help-examples"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    admin_rows = documented_admin_rows(admin)
    routes = {"admin": sorted(route for row in admin_rows for route in row["routes"])}
    for surface in _LISTENERS:
        routes[surface] = sorted(
            documented_listener_routes(listeners, surface).elements()
        )
    if not all(routes.values()):
        raise ValueError("A published route inventory is empty")
    files = sorted(path.relative_to(root) for path in (root / _ASSISTANT).glob("*.py"))
    if not files:
        raise ValueError("No assistant runtime files found")
    runtime = set(files) | set(_ADDITIONAL_RUNTIME_FILES)
    hashes = {path.as_posix(): _sha256(root / path) for path in sorted(runtime)}
    workflow_hashes = {
        path.as_posix(): _workflow_digest(root / path)
        for path in sorted(_workflow_sources(admin_rows) - runtime)
    }
    return {
        "routes": routes,
        "admin_rows": admin_rows,
        "dashboard": json.loads(dashboard.stdout),
        "hashes": hashes,
        "workflow_hashes": workflow_hashes,
    }


def _verify_hashes(
    root: Path, hashes: dict[str, str], workflow_hashes: dict[str, str] | None = None
) -> int:
    expected = dict(hashes)
    workflow_hashes = workflow_hashes or {}
    if expected.keys() & workflow_hashes.keys():
        raise ValueError("A workflow source duplicates a byte-exact runtime hash")
    if (root / _BUNDLED_CATALOG).exists():
        expected[_BUNDLED_CATALOG.as_posix()] = hashes[_CATALOG.as_posix()]
    for name, digest in sorted((expected | workflow_hashes).items()):
        path = (root / name).resolve()
        calculate = _workflow_digest if name in workflow_hashes else _sha256
        if (
            not path.is_relative_to(root)
            or not path.is_file()
            or calculate(path) != digest
        ):
            raise ValueError(f"Runtime file does not match the manifest: {name}")
    return len(expected) + len(workflow_hashes)


def _archive_identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _verify_archive_signature(archive: Path, pubkey: Path, signature: Path) -> None:
    check = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            str(pubkey),
            "-rawin",
            "-in",
            str(archive),
            "-sigfile",
            str(signature),
        ],
        capture_output=True,
        check=False,
        timeout=60,
    )
    if check.returncode:
        raise ValueError("Boot archive signature could not be verified")


def _boot_member_hashes(
    source, expected: dict[str, str], workflow_hashes: dict[str, str]
) -> dict[str, str]:
    found = {}
    with gzip.GzipFile(fileobj=source) as compressed:
        with tarfile.open(fileobj=compressed, mode="r:") as archive:
            for entry in archive:
                archive.members.clear()
                path = PurePosixPath(entry.name)
                if path.is_absolute() or ".." in path.parts:
                    raise ValueError("Boot archive contains a non-relative member")
                if path.parts[:2] != ("opt", "gadnet"):
                    continue
                name = PurePosixPath(*path.parts[2:]).as_posix()
                if name not in expected:
                    continue
                if name in found or not entry.isfile() or entry.issparse():
                    raise ValueError(
                        f"Boot archive member must be a unique regular file: {name}"
                    )
                member = archive.extractfile(entry)
                if member is None:
                    raise ValueError(f"Boot archive member could not be read: {name}")
                with member:
                    if name in workflow_hashes:
                        found[name] = _workflow_digest_stream(member)
                    else:
                        found[name] = file_digest(member, "sha256").hexdigest()
        if compressed.read(tarfile.BLOCKSIZE) != bytes(tarfile.BLOCKSIZE):
            raise ValueError("Boot archive is missing its second end marker")
        while padding := compressed.read(1024 * 1024):
            if padding.strip(b"\0"):
                raise ValueError("Boot archive contains data after the end marker")
    return found


def _deployment_hashes(
    manifest: dict[str, Any],
) -> tuple[dict[str, str], dict[str, str], set[str]]:
    hashes = dict(manifest["hashes"])
    workflow_hashes = manifest.get("workflow_hashes", {})
    if hashes.keys() & workflow_hashes.keys():
        raise ValueError("A workflow source duplicates a byte-exact runtime hash")
    expected = hashes | workflow_hashes
    if not expected:
        raise ValueError("The manifest has no expected runtime files")
    bundled = _BUNDLED_CATALOG.as_posix()
    optional_catalog = _CATALOG.as_posix() in hashes and bundled not in expected
    optional = {bundled} if optional_catalog else set()
    if optional_catalog:
        expected[bundled] = hashes[_CATALOG.as_posix()]
    return expected, workflow_hashes, optional


def _signed_boot_hashes(
    archive_path: Path,
    pubkey: Path,
    signature: Path,
    expected: dict[str, str],
    workflow_hashes: dict[str, str],
) -> dict[str, str]:
    if not stat.S_ISREG(archive_path.stat().st_mode):
        raise ValueError("Boot archive must be a regular file")
    with archive_path.open("rb") as source:
        info = os.fstat(source.fileno())
        before = _archive_identity(info)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Boot archive must be a regular file")
        _verify_archive_signature(archive_path, pubkey, signature)
        if before != _archive_identity(archive_path.stat()):
            raise ValueError("Boot archive changed during signature verification")
        found = _boot_member_hashes(source, expected, workflow_hashes)
        if before != _archive_identity(archive_path.stat()):
            raise ValueError("Boot archive changed during member verification")

    return found


def _deployment_diff(
    actual: dict[str, str], expected: dict[str, str], optional: set[str]
) -> tuple[list[str], list[str]]:
    return (
        sorted(expected.keys() - optional - actual.keys()),
        sorted(name for name, digest in actual.items() if expected[name] != digest),
    )


def verify_persistence(
    archive_path: Path, pubkey: Path, signature: Path, manifest: dict[str, Any]
) -> dict[str, int | bool]:
    expected, workflow_hashes, optional = _deployment_hashes(manifest)
    found = _signed_boot_hashes(
        archive_path, pubkey, signature, expected, workflow_hashes
    )
    missing, different = _deployment_diff(found, expected, optional)
    if missing or different:
        raise ValueError(
            f"Boot archive differs from the manifest ({len(missing)} missing, "
            f"{len(different)} changed). Sample: {', '.join((missing + different)[:5])}"
        )
    return {"signature_verified": True, "files_verified": len(found)}


def deployment_status(
    root: Path,
    archive_path: Path,
    pubkey: Path,
    signature: Path,
    manifest: dict[str, Any],
) -> dict:
    expected, workflows, optional = _deployment_hashes(manifest)
    boot = _signed_boot_hashes(archive_path, pubkey, signature, expected, workflows)
    installed = {}
    root = root.resolve()
    for name in sorted(expected):
        path = (root / name).resolve()
        if not path.is_relative_to(root):
            raise ValueError(f"Manifest file is outside the installation root: {name}")
        try:
            if not stat.S_ISREG(path.stat().st_mode):
                raise ValueError(f"Installed file must be a regular file: {name}")
            calculate = _workflow_digest if name in workflows else _sha256
            installed[name] = calculate(path)
        except FileNotFoundError:
            continue
    optional -= boot.keys() | installed.keys()

    result: dict[str, Any] = {"signature_verified": True}
    matches = True
    for label, files in (("installed", installed), ("boot_archive", boot)):
        missing, different = _deployment_diff(files, expected, optional)
        result[label] = {
            "matching": len(files) - len(different),
            "missing": missing,
            "different": different,
        }
        matches &= not missing and not different
    result["matches_target"] = matches
    result["installed_boot_differences"] = sorted(
        name for name in expected if installed.get(name) != boot.get(name)
    )
    return result


def _panel_path(path: str) -> str:
    if path.startswith("/"):
        return path
    return "/admin" + (f"/{path}" if path else "")


def verify_panel_routes(entries: Iterable[RouteEntry]) -> dict[str, int]:
    from api.admin.voice.panel_guide import PANEL_DESTINATIONS

    registered = {
        entry.path.rstrip("/")
        for entry in entries
        if entry.endpoint is not None and "GET" in entry.methods
    }
    pages = set()
    for destination in PANEL_DESTINATIONS:
        href = _panel_path(destination.path)
        link = urlsplit(href)
        route = link.path.rstrip("/")
        if (
            link.scheme
            or link.netloc
            or not href.startswith("/")
            or href.startswith("//")
            or route not in registered
        ):
            raise ValueError(f"Assistant link has no registered GET page: {href!r}")
        pages.add(route)
    return {"destinations": len(PANEL_DESTINATIONS), "registered_pages": len(pages)}


def _verify_routes(
    expected: dict[str, list[list[str]]], admin_rows: list[AdminRouteRow]
) -> tuple[dict[str, int], dict[str, int], dict[str, Any]]:
    from api.app_factory import create_app
    from api.browser.listener import create_browser_api_app
    from api.browser.remote_connector import remote_app
    from api.core.route_inventory import iter_routes
    from api.network.captive_portal.http_app import create_http_captive_app

    main = tuple(iter_routes(create_app()))
    actual = {
        "admin": registered_admin_routes(main),
        "main": registered_listener_routes(main, "main"),
        "captive": registered_listener_routes(
            iter_routes(create_http_captive_app()), "captive"
        ),
        "household": registered_listener_routes(
            iter_routes(create_browser_api_app()), "household"
        ),
        "relay": registered_listener_routes(iter_routes(remote_app()), "relay"),
    }
    for surface, observed in actual.items():
        documented = Counter(tuple(row) for row in expected[surface])
        if observed != documented:
            raise ValueError(
                f"Route inventory mismatch for {surface}: "
                f"undocumented {list((observed - documented).elements())!r}, "
                f"documented only {list((documented - observed).elements())!r}"
            )
    return (
        {surface: sum(routes.values()) for surface, routes in actual.items()},
        verify_panel_routes(main),
        verify_admin_workflows(main, admin_rows),
    )


def _measure(cases: Iterable[tuple], check: Callable[..., None]) -> dict:
    timings = []
    for case in cases:
        started = perf_counter()
        check(*case)
        timings.append((perf_counter() - started) * 1000)
    return _timing_report(timings)


def _timing_report(timings: list[float]) -> dict:
    if not timings:
        raise ValueError("A published example group is empty")
    p95 = (
        quantiles(timings, n=20, method="inclusive")[18]
        if len(timings) > 1
        else timings[0]
    )
    return {
        "cases": len(timings),
        "median_ms": round(median(timings), 3),
        "p95_ms": round(p95, 3),
    }


def _dashboard_operations(row: dict[str, str]) -> list[str]:
    operation = row["operation"]
    if operation == "create_user" and (
        "a następnie" in row["prompt"] or ", then" in row["prompt"]
    ):
        return ["create_user", "assign_owner", "move_device"]
    return [operation]


def _information_cases(
    language: str,
) -> dict[str, list[tuple[str, str, object, str | None]]]:
    from api.admin.voice.knowledge import _ARTICLES, help_examples
    from api.admin.voice.panel_actions import _ACTIONS
    from api.admin.voice.panel_guide import PANEL_DESTINATIONS, navigation_examples

    destinations = {page.en: page for page in PANEL_DESTINATIONS}
    actions: list[tuple[str, str, object, str | None]] = []
    for action in _ACTIONS:
        page = destinations[action.destination]
        path = _panel_path(page.path)
        if action.control:
            path = f"{path.partition('#')[0]}#{action.control}"
        navigation = {"path": path, "label": getattr(page, language)}
        actions.extend(
            (prompt, "navigation", navigation, getattr(action, language))
            for prompt in action.phrases
        )
    return {
        "navigation": [
            (
                example["pl"] if language == "pl" else example["en"],
                "navigation",
                {"path": _panel_path(page.path), "label": getattr(page, language)},
                None,
            )
            for page, example in zip(
                PANEL_DESTINATIONS, navigation_examples(), strict=True
            )
        ],
        "knowledge": [
            (
                example["pl"] if language == "pl" else example["en"],
                "sources",
                [
                    {"label": label, "url": url}
                    for label, url in dict.fromkeys(
                        ((article.source, article.url), *article.extra_sources)
                    )
                ],
                getattr(article, language),
            )
            for article, example in zip(_ARTICLES, help_examples(), strict=True)
        ],
        "panel_actions": actions,
    }


def verify_panel_control_anchors(root: Path) -> int:
    from api.admin.voice.panel_actions import _ACTIONS
    from api.admin.voice.panel_guide import PANEL_DESTINATIONS

    destinations = {page.en: _panel_path(page.path) for page in PANEL_DESTINATIONS}
    controls = {
        (destinations[action.destination].partition("#")[0], action.control)
        for action in _ACTIONS
        if action.control
    }
    ids_by_path = {
        path: Counter(
            re.findall(
                r'(?<![\w-])id="([a-z][a-z0-9_-]*)"',
                (root / template).read_text(encoding="utf-8"),
            )
        )
        for path, template in _PANEL_CONTROL_TEMPLATES.items()
    }
    for path, control in sorted(controls):
        if path not in ids_by_path or ids_by_path[path][control] != 1:
            raise ValueError(f"Expected a unique panel control for {path}#{control}")
    return len(controls)


def _information_matches(
    reply: dict | None, key: str, expected: object, message: str | None
) -> bool:
    return bool(
        reply
        and reply["success"]
        and reply.get("details", {}).get(key) == expected
        and (message is None or reply["message"] == message)
    )


def _verify_examples(dashboard: list[dict[str, str]]) -> tuple[dict, int]:
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.assistant_models import (
        OPERATIONS,
        READ_OPERATIONS,
        DeviceView,
        RoutinePlan,
    )
    from api.admin.voice.assistant_session import direct_request, informational_reply
    from api.admin.voice.help_catalog import READ_EXAMPLES, device_read_examples

    changes = set(OPERATIONS) - READ_OPERATIONS
    if set(READ_EXAMPLES) != READ_OPERATIONS:
        raise ValueError(
            "The published read examples do not cover the registered reads"
        )

    def check_read(
        prompt: str, language: str, operations: list[str], view=None, target=None
    ):
        identifier = uuid4()
        if (
            informational_reply(prompt, "coverage-probe", identifier, language)
            is not None
        ):
            raise ValueError(
                f"A prompt resolved to information instead of a read or plan: {prompt}"
            )
        command = direct_request(prompt, "coverage-probe", identifier)
        steps = command.steps if isinstance(command, RoutinePlan) else [command]
        if [getattr(step, "operation", None) for step in steps] != operations:
            raise ValueError(
                f"Unexpected operation for {prompt!r}, expected {operations!r}"
            )
        if view and (command.device_view, command.target) != (view, target):
            raise ValueError(f"Unexpected device selection for {prompt!r}")

    def check_information(
        prompt: str,
        language: str,
        key: str,
        expected: object,
        message: str | None = None,
    ):
        reply = informational_reply(prompt, "coverage-probe", uuid4(), language)
        if not _information_matches(reply, key, expected, message):
            raise ValueError(f"Unexpected informational reply for {prompt!r}")

    fixture = Inventory(
        devices=[
            {"id": "laptop", "name": "Laptop i dom", "type": "computer"},
            {"id": "camera", "name": "Kamera nad drzwiami", "type": "camera"},
            {"id": "printer", "name": "Drukarka TCP 631", "type": "printer"},
        ]
    )
    device_names = {
        "camera": "Kamera nad drzwiami",
        "camera_credentials": "Kamera nad drzwiami",
        "printer": "Drukarka TCP 631",
    }
    device_examples = device_read_examples(fixture)
    if set(device_examples) != set(get_args(DeviceView)):
        raise ValueError("The published device examples do not cover the modeled views")
    report = {}
    for index, language in enumerate(_LANGUAGES):
        prompts = [row for row in dashboard if row["language"] == language]
        if changes - {row["operation"] for row in prompts}:
            raise ValueError(
                f"Dashboard examples omit a registered change in {language}"
            )
        report[language] = {
            "reads": _measure(
                (
                    (examples[index], language, [operation])
                    for operation, examples in READ_EXAMPLES.items()
                ),
                check_read,
            ),
            **{
                group: _measure(
                    (
                        (prompt, language, key, expected, message)
                        for prompt, key, expected, message in cases
                    ),
                    check_information,
                )
                for group, cases in _information_cases(language).items()
            },
            "dashboard": _measure(
                (
                    (
                        row["prompt"],
                        language,
                        _dashboard_operations(row),
                    )
                    for row in prompts
                ),
                check_read,
            ),
            "device_views": _measure(
                (
                    (
                        examples[index],
                        language,
                        ["get_device"],
                        view,
                        device_names.get(view, "Laptop i dom"),
                    )
                    for view, examples in device_examples.items()
                ),
                check_read,
            ),
        }
    return report, len(changes)


def _wan_kernel_ipv4() -> tuple[str, set[str]]:
    from api.core.config import read_interface_roles

    roles = read_interface_roles()
    interface = roles.get("WAN_L3_IFACE") or roles.get("WAN_IFACE")
    if roles.get("IFACE_DETECT_STATUS") != "ok" or not interface:
        raise ValueError("No current WAN interface for the live comparison")
    rows = json.loads(
        subprocess.check_output(
            ["ip", "-j", "-4", "address", "show", "dev", interface], timeout=3
        )
    )
    addresses = {
        row["local"]
        for link in rows
        for row in link["addr_info"]
        if row["scope"] == "global" and row.get("valid_life_time") != 0
    }
    if not addresses:
        raise ValueError("The live WAN comparison requires an active IPv4 assignment")
    return interface, addresses


def _fixture_admin_request(
    *, sid: str = "coverage-probe", fresh: bool = True
) -> tuple[User, Request]:
    from fastapi import Request

    from api.auth.models import User

    admin = User(
        username="coverage-probe",
        full_name="Coverage probe",
        email="probe@example.test",
        hashed_password="unused",
        roles=["admin"],
    )
    request = Request(
        {
            "type": "http",
            "headers": [],
            "client": ("192.0.2.9", 1234),
            "state": {
                "fixture_fresh_proof": fresh,
                "verified_passkey_claims": {
                    "type": "access",
                    "sid": sid,
                    "username": admin.username,
                    "auth_proof_id": "first",
                },
            },
        }
    )
    return admin, request


async def verify_status_dispatch() -> dict:
    from api.admin.routes import voice
    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_models import STATUS_OPERATIONS
    from api.admin.voice.dispatcher import ExecutionResult
    from api.admin.voice.help_catalog import READ_EXAMPLES

    admin, request = _fixture_admin_request()
    if len(set(STATUS_OPERATIONS)) != len(STATUS_OPERATIONS):
        raise ValueError("The status registry contains duplicate operations")
    expected_targets = {
        "get_zone_configuration": ("gościnnej", "guest"),
        "get_dns_named_list_detail": ("Szkoła", "School"),
        "get_dns_category_detail": ("Hazard", "Gambling"),
        "get_dns_category_source_detail": ("CERT", "CERT"),
        "get_dns_subscribed_source_detail": ("CERT", "CERT"),
        "get_dns_policy_detail": ("Rodzina", "Family"),
        "get_dns_policy_scope_assignments": ("zone", "zone"),
        "get_issued_certificate_detail": ("123", "123"),
        "get_tls_fingerprint_entry": ("entry-123", "entry-123"),
        "get_config_value": ("system:default_timezone", "system:default_timezone"),
    }
    report = {}
    with (
        patch.object(voice, "_is_voice_enabled", return_value=True),
        patch.object(voice, "_is_voice_feedback_enabled", return_value=False),
        patch.object(voice.voice_history, "record", AsyncMock()),
        patch.object(assistant_session._audit, "_safe_log_audit", AsyncMock()) as audit,
        patch.object(assistant_session, "read_status", AsyncMock()) as reader,
        patch.object(
            assistant_session,
            "load_inventory",
            AsyncMock(side_effect=ValueError("Unexpected inventory read")),
        ),
    ):
        async with voice._voice_job:
            for index, language in enumerate(_LANGUAGES):
                timings = []
                for operation in STATUS_OPERATIONS:
                    prompt = READ_EXAMPLES[operation][index]
                    details = {"fixture_operation": operation}
                    reader.reset_mock()
                    audit.reset_mock()
                    reader.return_value = ExecutionResult(
                        action=operation,
                        success=True,
                        message=operation,
                        speech_text=operation,
                        details=details,
                    )
                    with patch(
                        "api.i18n.get_configured_language", return_value=language
                    ):
                        started = perf_counter()
                        reply = await voice.plan_assistant_action(
                            voice.AssistantRequest(
                                prompt=prompt, conversation_id=uuid4()
                            ),
                            request,
                            admin,
                        )
                        timings.append((perf_counter() - started) * 1000)
                    if (
                        reader.await_count != 1
                        or reader.await_args.args != (operation, language)
                        or reader.await_args.kwargs.get("request") is not request
                        or (
                            operation in expected_targets
                            and reader.await_args.kwargs.get("target")
                            != expected_targets[operation][index]
                        )
                        or not reply.get("success")
                        or reply.get("requires_confirmation")
                        or reply.get("confirmation_token")
                        or reply["details"]["results"][0]["data"] != details
                        or audit.await_count != 1
                        or audit.await_args.args
                        != (
                            "assistant_read",
                            admin.username,
                            {"operations": [operation]},
                        )
                    ):
                        raise ValueError(
                            f"Unexpected {language} handler path for {operation}: {prompt!r}"
                        )
                report[language] = _timing_report(timings)
    return report


async def verify_information_dispatch() -> dict:
    from api.admin.routes import voice
    from api.admin.voice import assistant_session

    admin, request = _fixture_admin_request()
    report: dict = {}
    with (
        patch.object(voice, "_is_voice_enabled", return_value=True),
        patch.object(voice, "_is_voice_feedback_enabled", return_value=False),
        patch.object(voice.voice_history, "record", AsyncMock()),
        patch.object(
            assistant_session,
            "direct_request",
            side_effect=ValueError("Informational request reached action planning"),
        ),
    ):
        async with voice._voice_job:
            for language in _LANGUAGES:
                report[language] = {}
                with patch("api.i18n.get_configured_language", return_value=language):
                    for group, cases in _information_cases(language).items():
                        timings = []
                        for prompt, key, expected, message in cases:
                            payload = voice.AssistantRequest(
                                prompt=prompt, conversation_id=uuid4()
                            )
                            started = perf_counter()
                            reply = await voice.plan_assistant_action(
                                payload, request, admin
                            )
                            timings.append((perf_counter() - started) * 1000)
                            if (
                                not _information_matches(reply, key, expected, message)
                                or reply.get("requires_confirmation")
                                or reply.get("confirmation_token")
                                or reply.get("speech_pending")
                            ):
                                raise ValueError(
                                    f"Unexpected {language} {group} reply for {prompt!r}"
                                )
                        report[language][group] = _timing_report(timings)
    return report


def _fixture_read_cases(
    index: int, inventory: Inventory
) -> Iterable[tuple[str, str, dict, str]]:
    from api.admin.voice.assistant_models import (
        NAMED_ACCOUNT_OPERATIONS,
        READ_OPERATIONS,
        STATUS_OPERATIONS,
    )
    from api.admin.voice.help_catalog import READ_EXAMPLES, device_read_examples

    devices = {row["name"]: row for row in inventory.devices}
    pairs = {
        "get_device_access": ("LAPTOP", "DRUKARKA" if index == 0 else "PRINTER"),
        "get_device_pair_traffic": ("LAPTOP", "DRUKARKA" if index == 0 else "PRINTER"),
        "get_mdns_device_path": ("LAPTOP", "DRUKARKA" if index == 0 else "PRINTER"),
        "get_camera_recorder_path": ("NVR", "BRAMA"),
        "get_direct_print_path": ("LAPTOP", "LASER"),
    }
    zone = "trusted" if index == 0 else "guest"
    expected: dict[str, dict] = {
        "get_device": {"target": "client", "mac": devices["LAPTOP"]["mac"]},
        "get_managed_switch_port": {"target": "Core", "port": 3},
        "get_port_vlan": {"target": None if index == 0 else "eth1"},
        "get_threat_connection_history": {
            "mac": devices["LAPTOP"]["mac"],
            "destination": "203.0.113.27",
            "protocol": "tcp",
            "port": 443,
        },
        "get_scoped_internet_pause": {"scope": "zone", "target": "guest"},
        "get_scoped_dns_list_assignments": {"scope": "zone", "target": "guest"},
        "get_scoped_ai_access": (
            {"scope": "zone", "target": "guest"}
            if index == 0
            else {"scope": "user", "target": "anna"}
        ),
        "get_zone_internet_access": {"zone": zone},
        "get_zone_tls_fingerprint_policy": {"zone": zone},
        "get_zone_access": {"source": "guest", "destination": "trusted"},
        "get_zone_history": {"kind": "zone", "target": "guest"},
        "list_devices": {"owner": "admin"} if index == 0 else {},
        **{operation: {"username": "anna"} for operation in NAMED_ACCOUNT_OPERATIONS},
    }
    expected["get_account_browser_blocks"]["days"] = 7 if index == 0 else 1
    expected["get_account_guardian_domain"]["domain"] = "example.com"
    expected["get_account_history"] = {"kind": "user", "target": "anna"}
    for operation, (source, destination) in pairs.items():
        expected[operation] = {
            key: {"name": name, "mac": devices[name]["mac"]}
            for key, name in (("source", source), ("destination", destination))
        }
    for operation in sorted(READ_OPERATIONS - set(STATUS_OPERATIONS)):
        yield READ_EXAMPLES[operation][index], operation, expected.get(
            operation, {}
        ), "reads"
    for view, examples in device_read_examples(inventory).items():
        name = {
            "camera": "BRAMA",
            "camera_credentials": "BRAMA",
            "printer": "DRUKARKA",
        }.get(view, "LAPTOP")
        yield examples[index], "get_device", {
            "target": devices[name]["id"],
            "mac": devices[name]["mac"],
            "device_view": view,
        }, "device_views"


def _fixture_read_inventory() -> Inventory:
    from api.admin.voice.assistant_context import Inventory

    return Inventory(
        devices=[
            {
                "id": identifier,
                "name": name,
                "type": kind,
                "zone": "trusted",
                "ip": f"192.0.2.{index}",
                "mac": f"02:00:00:00:00:{index:02x}",
            }
            for index, (identifier, name, kind) in enumerate(
                (
                    ("client", "LAPTOP", "computer"),
                    ("camera", "BRAMA", "camera"),
                    ("polish-printer", "DRUKARKA", "printer"),
                    ("english-printer", "PRINTER", "printer"),
                    ("laser", "LASER", "printer"),
                    ("recorder", "NVR", "computer"),
                ),
                9,
            )
        ],
        users=[{"id": "anna", "name": "Ania"}, {"id": "aneta", "name": "Aneta"}],
        zones=[{"id": "trusted", "name": "Trusted"}, {"id": "guest", "name": "Guest"}],
    )


async def verify_prepared_read_dispatch() -> dict:
    from copy import deepcopy

    from api.admin.routes import voice
    from api.admin.voice import assistant_session

    admin, request = _fixture_admin_request()
    fixture = _fixture_read_inventory()

    async def inventory(*_args, **_kwargs) -> Inventory:
        return deepcopy(fixture)

    async def populate_accounts(snapshot: Inventory, _operations: set[str]) -> None:
        snapshot.users = deepcopy(fixture.users)

    report = {}
    failures = []
    with (
        patch.object(voice, "_is_voice_enabled", return_value=True),
        patch.object(voice, "_is_voice_feedback_enabled", return_value=False),
        patch.object(voice.voice_history, "record", AsyncMock()),
        patch.object(assistant_session._audit, "_safe_log_audit", AsyncMock()) as audit,
        patch.object(assistant_session, "load_inventory", inventory),
        patch.object(assistant_session, "load_zone_inventory", inventory),
        patch.object(assistant_session, "complete_read_inventory", populate_accounts),
        patch.object(assistant_session.actions, "execute", AsyncMock()) as execute,
    ):
        async with voice._voice_job:
            for index, language in enumerate(_LANGUAGES):
                timings: dict[str, list[float]] = {"reads": [], "device_views": []}
                with patch("api.i18n.get_configured_language", return_value=language):
                    for prompt, operation, parameters, group in _fixture_read_cases(
                        index, fixture
                    ):
                        execute.reset_mock()
                        audit.reset_mock()
                        evidence = {"fixture_operation": operation}
                        execute.return_value = {
                            "success": True,
                            "message": operation,
                            "data": evidence,
                        }
                        started = perf_counter()
                        reply = await voice.plan_assistant_action(
                            voice.AssistantRequest(
                                prompt=prompt, conversation_id=uuid4()
                            ),
                            request,
                            admin,
                        )
                        timings[group].append((perf_counter() - started) * 1000)
                        if execute.await_count != 1:
                            failures.append(
                                f"{language} read did not execute exactly once: {prompt!r}, {reply.get('message')!r}"
                            )
                            continue
                        step, _, received_request, received_user = (
                            execute.await_args.args
                        )
                        if (
                            step.operation != operation
                            or any(
                                step.params.get(key) != value
                                for key, value in parameters.items()
                            )
                            or received_request is not request
                            or received_user is not admin
                            or execute.await_args.kwargs.get("language") != language
                            or not reply.get("success")
                            or reply.get("requires_confirmation")
                            or reply.get("confirmation_token")
                            or reply["details"]["results"][0]["data"] != evidence
                            or audit.await_count != 1
                            or audit.await_args.args
                            != (
                                "assistant_read",
                                admin.username,
                                {"operations": [operation]},
                            )
                        ):
                            failures.append(
                                f"Unexpected {language} prepared read for {operation}: {prompt!r}, {step.params!r}"
                            )
                report[language] = {
                    group: _timing_report(times) for group, times in timings.items()
                }
    if failures:
        raise ValueError("\n".join(failures))
    return report


async def _expect_http_rejection(call: Awaitable, status_code: int) -> None:
    from fastapi import HTTPException

    try:
        await call
    except HTTPException as error:
        if error.status_code == status_code:
            return
        raise ValueError(
            f"Expected HTTP {status_code}, received {error.status_code}"
        ) from error
    raise ValueError(f"Expected HTTP {status_code}, but the request was accepted")


async def _verify_change_case(
    row,
    admin,
    request,
    foreign,
    expired,
    prepare,
    execute,
    audit,
    *,
    expected_operations: list[str] | None = None,
):
    from api.admin.routes import voice

    prompt = row["prompt"]
    expected = expected_operations or _dashboard_operations(row)
    conversation = uuid4()
    payload = voice.AssistantRequest(prompt=prompt, conversation_id=conversation)
    prepare.reset_mock()
    execute.reset_mock()
    audit.reset_mock()
    proposed = await voice.plan_assistant_action(payload, request, admin)
    if (
        not proposed.get("success")
        or not proposed.get("requires_confirmation")
        or not proposed.get("confirmation_token")
        or proposed.get("steps") != expected
        or [call.args[0].operation for call in prepare.await_args_list] != expected
        or execute.await_count
    ):
        raise ValueError(
            f"The change did not produce the expected unexecuted plan: {prompt!r}"
        )

    confirmation = voice.AssistantConfirmation(
        confirmation_token=proposed["confirmation_token"], conversation_id=conversation
    )
    await _expect_http_rejection(
        voice.confirm_assistant_action(confirmation, expired, admin), 403
    )
    await _expect_http_rejection(
        voice.confirm_assistant_action(confirmation, foreign, admin), 409
    )
    other_conversation = confirmation.model_copy(update={"conversation_id": uuid4()})
    await _expect_http_rejection(
        voice.confirm_assistant_action(other_conversation, request, admin), 409
    )
    await voice.cancel_assistant_action(confirmation, foreign, admin)
    if execute.await_count:
        raise ValueError(
            f"The plan executed without confirmation from its owner: {prompt!r}"
        )

    started = perf_counter()
    done = await voice.confirm_assistant_action(confirmation, request, admin)
    elapsed = (perf_counter() - started) * 1000
    replay = await voice.confirm_assistant_action(confirmation, request, admin)
    if (
        not done.get("success")
        or replay != done
        or [step["operation"] for step in done["details"]["results"]] != expected
        or [call.args[0].operation for call in execute.await_args_list] != expected
        or any(
            call.args[2] is not request or call.args[3] is not admin
            for call in execute.await_args_list
        )
        or [
            call.args[2]["operation"]
            for call in audit.await_args_list
            if call.args[:2] == ("assistant_action", admin.username)
        ]
        != expected
    ):
        raise ValueError(
            f"The confirmed plan, replay or audit differed from the proposal: {prompt!r}"
        )

    replacement = await voice.plan_assistant_action(payload, request, admin)
    cancelled = voice.AssistantConfirmation(
        confirmation_token=replacement["confirmation_token"],
        conversation_id=conversation,
    )
    await voice.cancel_assistant_action(cancelled, request, admin)
    await _expect_http_rejection(
        voice.confirm_assistant_action(cancelled, request, admin), 409
    )
    if execute.await_count != len(expected):
        raise ValueError(f"A cancelled plan reached the action dispatcher: {prompt!r}")
    return elapsed


async def _verify_confirmation_invalidation(prompt, admin, request, execute) -> None:
    from api.admin.routes import voice
    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_context import Inventory

    conversation = uuid4()
    payload = voice.AssistantRequest(prompt=prompt, conversation_id=conversation)
    target = {"id": "test-client", "name": "Fixture client", "zone": "guest"}
    original = Inventory(devices=[target])
    changed = Inventory(devices=[{**target, "zone": "isolated"}])

    async def propose():
        proposal = await voice.plan_assistant_action(payload, request, admin)
        if not proposal.get("requires_confirmation") or not proposal.get(
            "confirmation_token"
        ):
            raise ValueError("The invalidation fixture could not create a pending plan")
        token = proposal["confirmation_token"]
        return (
            voice.AssistantConfirmation(
                confirmation_token=token, conversation_id=conversation
            ),
            assistant_session._pending[token],
        )

    execute.reset_mock()
    stale, pending = await propose()
    pending.steps[0].preconditions.append(
        {"kind": "device", "id": target["id"], "row": target}
    )
    with patch.object(
        assistant_session, "load_inventory", AsyncMock(side_effect=[changed, original])
    ) as load:
        await _expect_http_rejection(
            voice.confirm_assistant_action(stale, request, admin), 409
        )
        await _expect_http_rejection(
            voice.confirm_assistant_action(stale, request, admin), 409
        )
        if load.await_count != 1:
            raise ValueError(
                "The rejected plan could be checked again after the target changed"
            )

    expired, pending = await propose()

    async def finish_after_deadline():
        pending.created -= assistant_session._CONFIRMATION_TTL_SECONDS
        return original

    with patch.object(assistant_session, "load_inventory", finish_after_deadline):
        await _expect_http_rejection(
            voice.confirm_assistant_action(expired, request, admin), 409
        )
    if execute.await_count or expired.confirmation_token in assistant_session._pending:
        raise ValueError(
            "An invalidated confirmation could reach the action dispatcher"
        )


async def _verify_confirmation_references(
    rows, admin, request, real_prepare, execute
) -> int:
    from copy import deepcopy

    from api.admin.routes import devices, voice
    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.assistant_models import RoutineCommand
    from api.admin.voice.command_intent import quick_plan_request
    from api.core.database import db
    from api.core.database_keys import DatabaseKeys
    from api.network.dns_filter.category_manager import category_manager

    cases = 0
    for row in rows:
        operation = row["operation"]
        if operation not in {"move_device", "authorize_device", "assign_policy"}:
            continue
        command = quick_plan_request(row["prompt"], admin.username)
        if (
            not isinstance(command, RoutineCommand)
            or command.operation != operation
            or not command.target
        ):
            raise ValueError(f"{operation}: missing standalone confirmation example")
        kind = "policy" if operation == "assign_policy" else "zone"
        collection = "policies" if kind == "policy" else "zones"
        label = command.policy if kind == "policy" else command.zone
        if not label:
            raise ValueError(f"{operation}: missing referenced configuration")
        original = Inventory(
            devices=[
                {
                    "id": "test-client",
                    "name": command.target,
                    "mac": "02:00:00:00:00:09",
                    "zone": "previous-zone",
                }
            ],
        )
        setattr(original, collection, [{"id": f"test-{kind}", "name": label}])
        current = original
        identifier = f"test-{kind}"
        if kind == "zone":
            key = DatabaseKeys.network_zone_key(identifier)
            id_field, name_field = "zone_id", "zone_name"
        else:
            key = DatabaseKeys.dns_policy_key(identifier)
            id_field, name_field = "policy_id", "name"
        stored = {id_field: identifier, name_field: label}
        if kind == "policy":
            stored["custom_blacklist"] = []
        primary_reply: list[dict | None] | None = [stored]

        async def inventory(**_kwargs):
            return deepcopy(current)

        async def primary(keys):
            if keys != [key]:
                raise AssertionError(f"{operation}: wrong primary reference key")
            if primary_reply is None:
                raise OSError("Fixture primary storage unavailable")
            return primary_reply

        async def propose():
            identifier = uuid4()
            proposal = await voice.plan_assistant_action(
                voice.AssistantRequest(
                    prompt=row["prompt"], conversation_id=identifier
                ),
                request,
                admin,
            )
            token = proposal.get("confirmation_token")
            if not proposal.get("requires_confirmation") or not token or execute.called:
                raise ValueError(
                    f"{operation}: expected a pending change before dispatch"
                )
            return voice.AssistantConfirmation(
                confirmation_token=token, conversation_id=identifier
            )

        with (
            patch.object(assistant_session, "load_inventory", inventory),
            patch.object(assistant_session.actions, "prepare", real_prepare),
            patch.object(db, "mget_primary", primary),
            patch.object(devices, "_refuse_own_admin_device", AsyncMock()),
            patch.object(devices, "_require_admin_zone_device", AsyncMock()),
            patch.object(devices, "_refuse_port_fixed_zone", AsyncMock()),
            patch.object(
                category_manager, "read_target_assignments", AsyncMock(return_value=[])
            ),
        ):
            renamed = "Renamed during confirmation"
            scenarios = [
                ([], [stored]),
                ([{"id": identifier, "name": renamed}], [stored]),
                (None, [None]),
                (None, [{**stored, name_field: renamed}]),
                (None, None),
            ]
            if kind == "policy":
                scenarios.append(
                    (None, [{**stored, "custom_blacklist": ["example.test"]}])
                )
            for reference, primary_data in scenarios:
                current = original
                primary_reply = [stored]
                execute.reset_mock()
                proposed = await propose()
                if reference is not None:
                    current = deepcopy(original)
                    setattr(current, collection, reference)
                primary_reply = primary_data
                try:
                    await _expect_http_rejection(
                        voice.confirm_assistant_action(proposed, request, admin), 409
                    )
                except ValueError as exc:
                    raise ValueError(
                        f"{operation}: changed {kind} reached confirmation"
                    ) from exc
                current = original
                primary_reply = [stored]
                await _expect_http_rejection(
                    voice.confirm_assistant_action(proposed, request, admin), 409
                )
                if execute.called:
                    raise ValueError(f"{operation}: stale {kind} reached execution")
                cases += 1
            execute.reset_mock()
            proposed = await propose()
            result = await voice.confirm_assistant_action(proposed, request, admin)
            if not result.get("success") or execute.await_count != 1:
                raise ValueError(
                    f"{operation}: unchanged reference could not be confirmed"
                )
    return cases


async def verify_change_dispatch(dashboard: list[dict[str, str]]) -> dict:
    from api.admin.routes import voice
    from api.admin.voice import assistant_session, maintenance
    from api.admin.voice.assistant_actions import PreparedStep
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.assistant_models import OPERATIONS, READ_OPERATIONS
    from api.admin.voice.help_catalog import READ_EXAMPLES

    admin, request = _fixture_admin_request()
    _, foreign = _fixture_admin_request(sid="separate-coverage-session")
    _, expired = _fixture_admin_request(fresh=False)
    changes = set(OPERATIONS) - READ_OPERATIONS
    real_prepare = assistant_session.actions.prepare

    async def prepare_step(command, *_args, **_kwargs) -> PreparedStep:
        return PreparedStep(
            operation=command.operation,
            label=command.operation,
            params={"username": "fixture-user"},
        )

    async def fixture_proof(current, username, **kwargs) -> bool:
        if (
            username != admin.username
            or kwargs.get("purpose") != "admin"
            or kwargs.get("allow_tls") is not False
        ):
            raise ValueError(
                "Unexpected authorization context for assistant confirmation"
            )
        return current.state.fixture_fresh_proof

    def forbid_model(*_args, **_kwargs):
        raise ValueError("A published change unexpectedly needed the model")

    report = {}
    with (
        patch.object(voice, "_is_voice_enabled", return_value=True),
        patch.object(voice, "_is_voice_feedback_enabled", return_value=False),
        patch.object(voice, "has_fresh_proof", fixture_proof),
        patch.object(voice._engine, "interpret_routine", forbid_model),
        patch.object(
            maintenance, "foreground_started", AsyncMock(side_effect=forbid_model)
        ),
        patch.object(voice.voice_history, "record", AsyncMock()),
        patch.object(assistant_session._audit, "_safe_log_audit", AsyncMock()) as audit,
        patch.object(
            assistant_session,
            "load_inventory",
            AsyncMock(side_effect=lambda **_: Inventory()),
        ),
        patch.object(
            assistant_session.actions, "prepare", AsyncMock(side_effect=prepare_step)
        ) as prepare,
        patch.object(
            assistant_session.actions,
            "execute",
            AsyncMock(
                return_value={"success": True, "message": "Fixture action executed"}
            ),
        ) as execute,
    ):
        for index, language in enumerate(_LANGUAGES):
            rows = [
                row
                for row in dashboard
                if row["language"] == language and row["operation"] in changes
            ]
            if {row["operation"] for row in rows} != changes:
                raise ValueError(f"The dashboard omits a change example in {language}")
            timings = []
            with patch("api.i18n.get_configured_language", return_value=language):
                for row in rows:
                    timings.append(
                        await _verify_change_case(
                            row,
                            admin,
                            request,
                            foreign,
                            expired,
                            prepare,
                            execute,
                            audit,
                        )
                    )
                rename = next(
                    row["prompt"] for row in rows if row["operation"] == "rename_device"
                )
                await _verify_confirmation_invalidation(rename, admin, request, execute)

                protected = "get_update_reboot_status"
                change = "disable_user"
                status_prompt = READ_EXAMPLES[protected][index].rstrip("?")
                change_prompt = next(
                    row["prompt"] for row in rows if row["operation"] == change
                )
                mixed_timings = []
                for steps, clauses in (
                    ([protected, change], [status_prompt, change_prompt]),
                    ([change, protected], [change_prompt, status_prompt]),
                ):
                    mixed_timings.append(
                        await _verify_change_case(
                            {"prompt": "; ".join(clauses)},
                            admin,
                            request,
                            foreign,
                            expired,
                            prepare,
                            execute,
                            audit,
                            expected_operations=steps,
                        )
                    )
                reference_cases = await _verify_confirmation_references(
                    rows, admin, request, real_prepare, execute
                )
            report[language] = {
                **_timing_report(timings),
                "operations": len(changes),
                "invalidation_cases": 2,
                "changed_references": reference_cases,
                "protected_mixed": _timing_report(mixed_timings),
            }
    return report


async def _lan_kernel_ipv4(wan_interface: str) -> set[tuple[str, str, int]]:
    from api.core.config import _get_system_value
    from api.network.zones.manager import zone_manager

    zones = await asyncio.wait_for(
        zone_manager.list_primary_zone_definitions(), timeout=3
    )
    if zones is None:
        raise ValueError("Current zone definitions are unavailable for the comparison")
    bridges = {zone.bridge_name for zone in zones if zone.bridge_name}
    bridges.add(str(_get_system_value("BRIDGE_LAN", "br-lan")))

    def read():
        rows = set()
        interfaces = {name for _, name in socket.if_nameindex()}
        for bridge in sorted((bridges & interfaces) - {wan_interface}):
            output = subprocess.check_output(
                ["ip", "-j", "-4", "address", "show", "dev", bridge],
                timeout=3,
            )
            links = json.loads(output)
            if len(links) != 1 or links[0].get("ifname") != bridge:
                raise ValueError("The kernel returned an unexpected LAN interface")
            for record in links[0].get("addr_info", []):
                if (
                    record.get("scope") != "global"
                    or record.get("valid_life_time") == 0
                ):
                    continue
                address = IPv4Address(record["local"])
                if not (
                    address.is_link_local
                    or address.is_loopback
                    or address.is_multicast
                    or address.is_unspecified
                ):
                    rows.add((bridge, str(address), record["prefixlen"]))
        return rows

    result = await asyncio.to_thread(read)
    if not result:
        raise ValueError("The live LAN comparison requires an assigned IPv4 address")
    return result


def _check_router_lan_evidence(data: dict, expected: set[tuple[str, str, int]]) -> None:
    rows = data.get("lan_ipv4_addresses") or []
    observed = {
        (row["interface"], row["address"], row["prefix_length"]) for row in rows
    }
    if (
        not data.get("zone_definitions_available")
        or len(rows) != len(expected)
        or observed != expected
    ):
        raise ValueError("The LAN reply did not match the live bridge addresses")


def _check_router_wan_evidence(data: dict, interface: str, expected: set[str]) -> None:
    addresses = data.get("wan_ipv4_addresses") or [data.get("wan_ip")]
    if (
        data.get("wan_interface") != interface
        or set(addresses) != expected
        or "observed_at" in data
    ):
        raise ValueError("The WAN reply did not match the live interface")


async def _verify_live_wan(*, include_lan: bool = False) -> dict:

    from api.admin.routes import voice
    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_context import Inventory

    interface, expected = _wan_kernel_ipv4()
    expected_lan = await _lan_kernel_ipv4(interface) if include_lan else None
    peer = "192.0.2.9" if "192.0.2.9" not in expected else "198.51.100.9"
    if peer in expected:
        raise ValueError(
            "The synthetic client addresses overlap the active WAN assignments"
        )
    admin, request = _fixture_admin_request()
    request.scope["client"] = (peer, 1234)
    inventory = Inventory(
        devices=[
            {
                "id": "probe-client",
                "name": "Probe client",
                "ip": peer,
                "mac": "02:00:00:00:00:09",
                "zone": "trusted",
            }
        ]
    )
    report: dict = {"live_client_to_wan": {}}
    if include_lan:
        report["live_router_lan_ipv4"] = {}
        report["live_compound_address_followups"] = {}
    with (
        patch.object(voice, "_is_voice_enabled", return_value=True),
        patch.object(voice, "_is_voice_feedback_enabled", return_value=False),
        patch.object(
            assistant_session, "load_inventory", AsyncMock(return_value=inventory)
        ),
        patch.object(assistant_session._audit, "_safe_log_audit", AsyncMock()) as audit,
        patch.object(voice.voice_history, "record", AsyncMock()),
    ):
        for (
            language,
            client_prompt,
            wan_prompt,
            lan_prompt,
            wan_followup,
            lan_followup,
        ) in (
            (
                "pl",
                "Jaki mam adres IP?",
                "Jaki jest adres WAN?",
                "Jaki adres ma router w LAN?",
                "A WAN?",
                "A w LAN-ie?",
            ),
            (
                "en",
                "What is my IP address?",
                "What is the WAN IP?",
                "What is the router's LAN IP?",
                "And WAN?",
                "What about LAN?",
            ),
        ):

            async def ask(prompt: str, identifier, *, operation=None) -> dict:
                audit.reset_mock()
                reply = await voice.plan_assistant_action(
                    voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
                    request,
                    admin,
                )
                if (
                    not reply["success"]
                    or reply.get("confirmation_token")
                    or reply.get("requires_confirmation")
                    or (
                        operation is not None
                        and (
                            audit.await_count != 1
                            or audit.await_args.args[-1] != {"operations": [operation]}
                        )
                    )
                ):
                    raise ValueError(f"Unsuccessful read for {prompt!r}")
                return reply

            timings, lan_timings = [], []
            with patch("api.i18n.get_configured_language", return_value=language):
                for _ in range(10):
                    identifier = uuid4()
                    own = await ask(client_prompt, identifier)
                    if peer not in own["message"]:
                        raise ValueError(
                            f"{language} client question returned the wrong address"
                        )
                    started = perf_counter()
                    wan = await ask(wan_prompt, identifier, operation="get_wan_address")
                    timings.append((perf_counter() - started) * 1000)
                    data = wan["details"]["results"][0]["data"]
                    _check_router_wan_evidence(data, interface, expected)
                    if expected_lan is not None:
                        for prompt, operation in (
                            (lan_prompt, "get_router_lan_ipv4"),
                            (wan_followup, "get_wan_address"),
                            (lan_followup, "get_router_lan_ipv4"),
                        ):
                            started = perf_counter()
                            reply = await ask(prompt, identifier, operation=operation)
                            elapsed = (perf_counter() - started) * 1000
                            data = reply["details"]["results"][0]["data"]
                            if operation == "get_router_lan_ipv4":
                                lan_timings.append(elapsed)
                                _check_router_lan_evidence(data, expected_lan)
                            else:
                                _check_router_wan_evidence(data, interface, expected)
                if expected_lan is not None:
                    compound_report: dict[str, int | float] = {"cases": 2}
                    wan_op, lan_op = "get_wan_address", "get_router_lan_ipv4"
                    for address, followup, first, second in (
                        (wan_prompt, lan_followup, wan_op, lan_op),
                        (lan_prompt, wan_followup, lan_op, wan_op),
                    ):
                        identifier = uuid4()
                        compound = await ask(
                            f"{client_prompt.rstrip('?')}; {address}", identifier
                        )
                        if audit.await_count != 1 or audit.await_args.args[-1] != {
                            "operations": ["get_device", first]
                        }:
                            raise ValueError(
                                f"{language} compound address operations changed"
                            )
                        device, router = compound["details"]["results"]
                        if device.get("data", {}).get("ip") != peer:
                            raise ValueError(
                                f"{language} compound client address mismatch"
                            )
                        started = perf_counter()
                        short = await ask(followup, identifier, operation=second)
                        elapsed = round((perf_counter() - started) * 1000, 3)
                        followup_data = short["details"]["results"][0]["data"]
                        if second == lan_op:
                            wan_data, lan_data = router["data"], followup_data
                            compound_report["to_lan_ms"] = elapsed
                        else:
                            wan_data, lan_data = followup_data, router["data"]
                            compound_report["to_wan_ms"] = elapsed
                        _check_router_wan_evidence(wan_data, interface, expected)
                        _check_router_lan_evidence(lan_data, expected_lan)
                    report["live_compound_address_followups"][
                        language
                    ] = compound_report
            report["live_client_to_wan"][language] = _timing_report(timings)
            if include_lan:
                report["live_router_lan_ipv4"][language] = _timing_report(lan_timings)
    if _wan_kernel_ipv4() != (interface, expected):
        raise ValueError("The WAN assignments changed during the comparison")
    if include_lan and await _lan_kernel_ipv4(interface) != expected_lan:
        raise ValueError("The LAN assignments changed during the comparison")
    return report


async def _observed_lan_device(
    peer: IPv4Address, wan_interface: str, wan_addresses: set[str]
) -> dict:
    from api.admin.voice.assistant_context import load_inventory
    from api.network.zones.manager import zone_manager

    routes = _read_ipv4_kernel_rows("route", "get", str(peer))
    if len(routes) != 1:
        raise ValueError("The kernel did not report a unique path to the client")
    route = routes[0]
    client_interface = route.get("dev")
    if (
        not client_interface
        or client_interface in {wan_interface, "lo"}
        or route.get("gateway")
        or str(peer) in wan_addresses
    ):
        raise ValueError("The supplied client must be directly attached to the LAN")
    neighbors = _read_ipv4_kernel_rows(
        "neigh", "show", "to", str(peer), "dev", client_interface
    )
    neighbor_macs = {row["lladdr"].casefold() for row in neighbors if row.get("lladdr")}

    await zone_manager.soft_initialize(read_only=True)
    inventory = await load_inventory(read_only=True)
    devices = [row for row in inventory.devices if row.get("ip") == str(peer)]
    if (
        len(devices) != 1
        or (devices[0].get("mac") or "").casefold() not in neighbor_macs
    ):
        raise ValueError(
            "The client has no unique inventory match in the neighbor table"
        )
    return devices[0]


async def _verify_observed_lan_peer(peer: IPv4Address) -> dict:
    from api.admin.routes import voice
    from api.admin.voice import assistant_session

    wan_interface, wan_addresses = _wan_kernel_ipv4()
    device = await _observed_lan_device(peer, wan_interface, wan_addresses)

    admin, request = _fixture_admin_request()
    request.scope["client"] = (str(peer), request.scope["client"][1])
    report = {}
    with (
        patch.object(voice, "_is_voice_enabled", return_value=True),
        patch.object(voice.voice_history, "record", AsyncMock()),
        patch.object(assistant_session._audit, "_safe_log_audit", AsyncMock()),
    ):
        for language, own_prompt, wan_prompt, wan_followup, own_followup in (
            ("pl", "Jaki mam adres IP?", "Jaki jest adres WAN?", "A WAN?", "A mój?"),
            (
                "en",
                "What is my IP address?",
                "What is the WAN IP?",
                "And WAN?",
                "And mine?",
            ),
        ):
            own_times: list[float] = []
            wan_times: list[float] = []
            return_times: list[float] = []

            async def ask(prompt: str, identifier, timings: list[float]) -> dict:
                started = perf_counter()
                reply = await voice.plan_assistant_action(
                    voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
                    request,
                    admin,
                )
                timings.append((perf_counter() - started) * 1000)
                if not reply["success"] or reply.get("requires_confirmation"):
                    raise ValueError(f"Unsuccessful read for {prompt!r}")
                rows = reply.get("details", {}).get("results", [])
                if len(rows) != 1 or not isinstance(rows[0].get("data"), dict):
                    raise ValueError(f"Missing evidence for {prompt!r}")
                return rows[0]["data"]

            with patch("api.i18n.get_configured_language", return_value=language):
                for prompt in (wan_prompt, wan_followup) * 5:
                    identifier = uuid4()
                    own = await ask(own_prompt, identifier, own_times)
                    wan = await ask(prompt, identifier, wan_times)
                    _check_router_wan_evidence(wan, wan_interface, wan_addresses)
                    returned = await ask(own_followup, identifier, return_times)
                    for data in (own, returned):
                        if (
                            data.get("ip") != str(peer)
                            or data.get("ip_basis") != "request_peer"
                            or data.get("id") != device["id"]
                            or data.get("zone") != device["zone"]
                        ):
                            raise ValueError(
                                "The client reply did not match live evidence"
                            )
            report[language] = {
                "own_address": _timing_report(own_times),
                "wan_after_own_address": _timing_report(wan_times),
                "own_address_after_wan": _timing_report(return_times),
            }
    if _wan_kernel_ipv4() != (wan_interface, wan_addresses):
        raise ValueError("The WAN assignments changed during the comparison")
    return report


async def _verify_website_diagnostics(peer: IPv4Address) -> dict:
    from api.admin.routes import voice
    from api.admin.voice import assistant_session, browser_diagnostics
    from api.admin.voice.session_scope import scoped_conversation_id

    device = await _observed_lan_device(peer, *_wan_kernel_ipv4())
    admin, request = _fixture_admin_request()
    _, other_login = _fixture_admin_request()
    other_login.state.verified_passkey_claims["auth_proof_id"] = "second"
    for candidate in (request, other_login):
        candidate.scope["client"] = (str(peer), candidate.scope["client"][1])

    async def ask(prompt: str, identifier: UUID, client: Request = request) -> dict:
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            client,
            admin,
        )

    def check_evidence(reply: dict, expected: dict, language: str, step: str) -> None:
        rows = (reply.get("details") or {}).get("results") or []
        if (
            not reply.get("success")
            or reply.get("confirmation_token")
            or reply.get("requires_confirmation")
            or len(rows) != 1
        ):
            raise ValueError(
                f"The website reply did not match the live diagnostic ({language}, "
                f"{step}): expected one successful read without confirmation"
            )
        data = rows[0].get("data")
        if data == expected:
            return
        fields = (
            "basis",
            "domain",
            "zone_dns_simulation",
            "dns_observation",
            "direct_internet_policy",
            "installed_ipv4_internet_access",
        )
        if isinstance(data, dict):
            differences = [
                field
                for field in fields
                if (field in data) != (field in expected)
                or data.get(field) != expected.get(field)
            ]
            if (data.keys() ^ expected.keys()) - set(fields):
                differences.append("unexpected fields")
            reason = ", ".join(differences) or "unrecognized evidence difference"
        else:
            reason = "missing diagnostic evidence"
        raise ValueError(
            f"The website reply did not match the live diagnostic ({language}, "
            f"{step}): {reason}"
        )

    def asks_for_site(reply: dict) -> bool:
        return (
            reply.get("needs_clarification") is True
            and reply.get("success") is False
            and "example.com" in (reply.get("message") or "")
            and not (reply.get("details") or {}).get("results")
        )

    cases = (
        ("pl", "example.com u mnie nie działa", "Dlaczego ta strona nie działa?"),
        ("en", "example.com doesn't work on my device", "This site doesn't work."),
    )
    report = {}
    with (
        patch.object(voice, "_is_voice_enabled", return_value=True),
        patch.object(voice.voice_history, "record", AsyncMock()),
        patch.object(assistant_session._audit, "_safe_log_audit", AsyncMock()),
    ):
        async with voice._voice_job:
            for language, prompt, reference in cases:
                timings = []
                with patch("api.i18n.get_configured_language", return_value=language):
                    for _ in range(3):
                        expected = (
                            await browser_diagnostics.browser_diagnostics_snapshot(
                                device["name"],
                                device["mac"],
                                "example.com",
                                language,
                                requester_ip=str(peer),
                            )
                        )
                        if not expected.get("success") or not isinstance(
                            expected.get("data"), dict
                        ):
                            raise ValueError(
                                "No live website diagnostic evidence was available"
                            )
                        evidence = expected["data"]
                        context = uuid4()
                        started = perf_counter()
                        direct = await ask(prompt, context)
                        timings.append((perf_counter() - started) * 1000)
                        check_evidence(direct, evidence, language, "direct")
                        if not asks_for_site(
                            await ask(reference, context, other_login)
                        ):
                            raise ValueError(
                                "A different login reused an existing website target"
                            )
                        check_evidence(
                            await ask(reference, context),
                            evidence,
                            language,
                            "reference",
                        )

                        pending = uuid4()
                        if not asks_for_site(await ask(reference, pending)):
                            raise ValueError(
                                "A new conversation did not ask for a website target"
                            )
                        foreign = await scoped_conversation_id(
                            other_login, admin, pending
                        )
                        if assistant_session.direct_request(
                            "EXAMPLE.COM.", admin.username, foreign
                        ):
                            raise ValueError(
                                "A different login reused a pending website target"
                            )
                        check_evidence(
                            await ask("EXAMPLE.COM.", pending),
                            evidence,
                            language,
                            "bare domain",
                        )
                report[language] = {
                    "direct": _timing_report(timings),
                    "matched_replies": 3 * len(timings),
                    "cross_login_references_rejected": 2 * len(timings),
                }
    return report


def _read_ipv4_kernel_rows(*args: str) -> list[dict]:
    output = subprocess.check_output(["ip", "-j", "-4", *args], timeout=3)
    return json.loads(output)


def _admin_listener_reference(
    interface: str, process: psutil.Process, port: int
) -> dict:
    import psutil

    links = json.loads(
        subprocess.check_output(
            ["ip", "-j", "address", "show", "dev", interface], timeout=3
        )
    )
    if len(links) != 1 or links[0].get("ifname") != interface:
        raise ValueError("The kernel returned an unexpected WAN interface")
    assigned: dict[int, set[IPv4Address | IPv6Address]] = {4: set(), 6: set()}
    for row in links[0]["addr_info"]:
        address = ip_address(row["local"])
        if address.is_unspecified or address.is_loopback or address.is_multicast:
            continue
        if isinstance(address, IPv4Address) and address.is_link_local:
            continue
        if address.version == 6 and (
            row.get("scope") not in {"global", "link"}
            or row.get("tentative")
            or row.get("dadfailed")
            or row.get("valid_life_time") == 0
        ):
            continue
        assigned[address.version].add(address)
    listeners = {
        ip_address(connection.laddr.ip)
        for connection in process.net_connections(kind="tcp")
        if connection.status == psutil.CONN_LISTEN and connection.laddr.port == port
    }

    reference = {}
    for version, wan in assigned.items():
        matched = sorted(
            str(local)
            for local in listeners
            if wan
            and (
                local in wan
                or (local.version == version and local.is_unspecified)
                or (version == 4 and getattr(local, "ipv4_mapped", None) in wan)
            )
        )
        if not wan:
            state = "no_wan_address"
        elif matched:
            state = "binding_observed"
        elif version == 4 and IPv6Address("::") in listeners:
            state = "dual_stack_unconfirmed"
        else:
            state = "no_binding"
        reference[f"ipv{version}"] = {
            "state": state,
            "wan_address_count": len(wan),
            "matched_bindings": matched,
        }
    return reference


async def _admin_input_reference(backend: str) -> dict[str, str | None]:
    from api.network.netfilter import names

    if backend == "nftables":
        from api.infrastructure.system.privileged import (
            PrivilegedOperationError,
            _run_async,
        )

        try:
            raw = await _run_async(
                "nft_list",
                ["chain", names.FAMILY, names.TABLE, names.BASE_INPUT],
                None,
                3,
            )
        except PrivilegedOperationError as exc:
            raise ValueError("The kernel nftables input chain is unavailable") from exc
        policies = [
            item["chain"].get("policy")
            for item in json.loads(raw)["nftables"]
            if "chain" in item and item["chain"].get("hook") == "input"
        ]
        if len(policies) != 1 or policies[0] not in ("accept", "drop"):
            raise ValueError("Unexpected kernel nftables input policy")
        return {"inet": policies[0]}

    raise ValueError(f"Unexpected firewall backend: {backend}")


async def _admin_wan_reference(process: psutil.Process, port: int) -> tuple:
    from api.core.config import resolve_wan_interface_optional
    from api.network.netfilter.backend import recorded_backend

    interface, backend = resolve_wan_interface_optional(), recorded_backend()
    if not interface or not backend:
        raise ValueError("The active WAN interface or firewall backend is unavailable")
    bindings, policies = await asyncio.gather(
        asyncio.to_thread(_admin_listener_reference, interface, process, port),
        _admin_input_reference(backend),
    )
    return interface, backend, bindings, policies


def _check_admin_wan_evidence(data: dict, expected: tuple, port: int) -> None:
    interface, backend, bindings, policies = expected
    listener, firewall = data.get("listener", {}), data.get("firewall", {})
    returned_policies = {
        family: row.get("default_policy") if row is not None else None
        for family, row in firewall.get("input_tables", {}).items()
    }
    age = firewall.get("observation_age_ms")
    if (
        data.get("external_reachability_verified") is not False
        or listener.get("families") != bindings
        or firewall.get("firewall_backend") != backend
        or returned_policies != policies
        or (backend == "nftables" and (type(age) is not int or not 0 <= age < 2000))
        or any(
            part.get("admin_tcp_port") != port or part.get("wan_interface") != interface
            for part in (listener, firewall)
        )
    ):
        raise ValueError(
            "Admin WAN evidence disagrees with the live listener or firewall"
        )


async def verify_live_admin_wan(pid: int) -> dict:
    import psutil

    from api.admin.routes import voice
    from api.admin.voice import api_listener_status, assistant_session
    from api.admin.voice.help_catalog import READ_EXAMPLES
    from api.core.config import MAIN_HTTPS_PORT
    from api.network.tcp_observation import process_tcp_listeners

    process = psutil.Process(pid)
    if process.cmdline()[-2:] != ["-m", "api.main"]:
        raise ValueError("The requested PID does not belong to the GADNET API")
    port = MAIN_HTTPS_PORT
    expected = await _admin_wan_reference(process, port)
    admin, request = _fixture_admin_request()
    request.scope["server"] = ("127.0.0.1", port)
    operation = "get_admin_wan_access_status"

    async def ask(prompt, identifier):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            request,
            admin,
        )

    report = {}
    with (
        patch.object(voice, "_is_voice_enabled", return_value=True),
        patch.object(voice, "_is_voice_feedback_enabled", return_value=False),
        patch.object(voice.voice_history, "record", AsyncMock()),
        patch.object(assistant_session._audit, "_safe_log_audit", AsyncMock()) as audit,
        patch.object(
            assistant_session,
            "load_inventory",
            AsyncMock(side_effect=ValueError("Unexpected inventory read")),
        ),
        patch.object(
            api_listener_status,
            "process_tcp_listeners",
            lambda: process_tcp_listeners(process),
        ),
    ):
        async with voice._voice_job:
            for index, language in enumerate(_LANGUAGES):
                followup = ("A z internetu?", "What about from the internet?")[index]
                with patch("api.i18n.get_configured_language", return_value=language):
                    if not (await ask(followup, uuid4())).get("needs_clarification"):
                        raise ValueError(
                            "An unscoped WAN follow-up did not ask for clarification"
                        )
                    identifier = uuid4()
                    opening = await ask(
                        READ_EXAMPLES["get_admin_wan_listener_status"][index],
                        identifier,
                    )
                    if not opening.get("success"):
                        raise ValueError("The opening admin listener read failed")
                    timings = []
                    for prompt in [READ_EXAMPLES[operation][index], *([followup] * 10)]:
                        audit.reset_mock()
                        started = perf_counter()
                        reply = await ask(prompt, identifier)
                        elapsed = (perf_counter() - started) * 1000
                        if (
                            not reply.get("success")
                            or reply.get("requires_confirmation")
                            or reply.get("confirmation_token")
                            or audit.await_count != 1
                            or audit.await_args.args[-1] != {"operations": [operation]}
                        ):
                            raise ValueError(
                                f"{language} admin WAN question did not perform the expected read"
                            )
                        evidence = reply["details"]["results"][0]["data"]
                        _check_admin_wan_evidence(evidence, expected, port)
                        if prompt == followup:
                            timings.append(elapsed)
                    report[language] = _timing_report(timings)
    if await _admin_wan_reference(process, port) != expected:
        raise ValueError("The WAN evidence changed during the comparison")
    return report


async def _verify_live_redis() -> dict:
    from api.admin.routes import voice
    from api.admin.voice import assistant_session, security_status
    from api.core.database import get_db

    backend = get_db().redis_backend
    await backend._connect()
    if await backend.client.ping() is not True:
        raise ValueError("The primary Redis client must respond to the audit reference")

    admin, request = _fixture_admin_request()
    report = {}
    with (
        patch.object(voice, "_is_voice_enabled", return_value=True),
        patch.object(voice, "_is_voice_feedback_enabled", return_value=False),
        patch.object(voice.voice_history, "record", AsyncMock()),
        patch.object(assistant_session._audit, "_safe_log_audit", AsyncMock()),
        patch.object(
            security_status,
            "_dashboard_health_evidence",
            AsyncMock(
                side_effect=AssertionError("Redis reply used dashboard evidence")
            ),
        ),
    ):
        for language, prompts in (
            ("pl", ("Czy Redis odpowiada?", "Stan Redis?")),
            ("en", ("Is Redis responding?", "Redis health?")),
        ):
            identifier = uuid4()
            handler_times: list[float] = []
            ping_times: list[float] = []
            with patch("api.i18n.get_configured_language", return_value=language):
                for prompt in prompts * 15:
                    started = perf_counter()
                    reply = await voice.plan_assistant_action(
                        voice.AssistantRequest(
                            prompt=prompt, conversation_id=identifier
                        ),
                        request,
                        admin,
                    )
                    handler_times.append((perf_counter() - started) * 1000)
                    if not reply["success"] or reply.get("requires_confirmation"):
                        raise ValueError(
                            f"{language} Redis question failed the live read"
                        )
                    evidence = reply["details"]["results"][0]["data"]
                    latency = evidence.get("latency_ms")
                    if (
                        evidence.get("basis") != "primary_redis_ping"
                        or evidence.get("probe") != "responding"
                        or type(latency) not in (int, float)
                        or not isfinite(latency)
                        or latency < 0
                    ):
                        raise ValueError(f"{language} Redis reply lacked live evidence")
                    ping_times.append(latency)
            report[language] = {
                **_timing_report(handler_times),
                "first_handler_ms": round(handler_times[0], 3),
                "max_handler_ms": round(max(handler_times), 3),
                "primary_ping": _timing_report(ping_times),
                "max_primary_ping_ms": max(ping_times),
            }
    if await backend.client.ping() is not True:
        raise ValueError("Primary Redis stopped responding during the audit")
    return report


def _scope_read_data(reply: dict, case: str) -> Any:
    rows = (reply.get("details") or {}).get("results") or []
    if (
        reply.get("success") is not True
        or reply.get("needs_clarification")
        or reply.get("requires_confirmation")
        or reply.get("confirmation_token")
        or len(rows) != 1
        or "data" not in rows[0]
    ):
        raise ValueError(f"{case}: expected one successful read")
    return rows[0]["data"]


def _check_scope_clarification(
    reply: dict, case: str, expected_words: tuple[str, ...]
) -> None:
    message = str(reply.get("message", "")).casefold()
    if (
        reply.get("success")
        or reply.get("needs_clarification") is not True
        or reply.get("requires_confirmation")
        or reply.get("confirmation_token")
        or (reply.get("details") or {}).get("results")
        or any(word not in message for word in expected_words)
    ):
        raise ValueError(f"{case}: expected clarification of the requested scope")


_LIVE_SCOPE_SCENARIOS = (
    (
        "pl",
        "Jakie strefy mają adresy",
        ("Podsieci", "Bramy"),
        ("podsieci", "bram", "urządzeń"),
        "Czy da się zalogować?",
        ("nazwę", "konta"),
    ),
    (
        "en",
        "What addresses do the zones have?",
        ("Subnets", "Gateways"),
        ("subnets", "gateway", "device"),
        "Can they sign in?",
        ("account", "name"),
    ),
)


async def _verify_live_conversation_scope() -> dict:
    from api.admin.routes import voice
    from api.admin.voice import assistant_actions, assistant_session
    from api.admin.voice.assistant_context import read_primary_user_rows
    from api.admin.voice.assistant_prompt import short_account_read_candidates
    from api.admin.voice.session_scope import scoped_conversation_id
    from api.network.zones.manager import zone_manager

    await zone_manager.soft_initialize(read_only=True)
    zones = await zone_manager.list_primary_zone_definitions()
    if not zones:
        raise ValueError("The live scope comparison requires saved zones")

    def account_questions(username: str) -> tuple[str, str]:
        return (
            f"Czy {username} może się jeszcze zalogować?",
            f"Do we still have an enabled account for {username}?",
        )

    account = next(
        (
            row
            for row in await read_primary_user_rows()
            if all(
                set(short_account_read_candidates(prompt)) == {"get_account_status"}
                for prompt in account_questions(row["id"])
            )
        ),
        None,
    )
    if account is None:
        raise ValueError("The live scope comparison requires a named account")

    admin, request = _fixture_admin_request(sid="scope-audit")
    _, other_login = _fixture_admin_request(sid="scope-audit")
    other_login.state.verified_passkey_claims["auth_proof_id"] = "second"

    expected_read: tuple[str, str] | None = None

    async def ask(
        prompt: str, identifier: UUID, *, read: tuple[str, str] | None = None
    ) -> dict:
        nonlocal expected_read
        expected_read = read
        reply = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            request,
            admin,
        )
        if expected_read is not None:
            raise ValueError("Missing expected scope read dispatch")
        return reply

    execute = assistant_actions.execute_reads

    async def checked_read(steps, inventory, client, user, language):
        nonlocal expected_read
        if expected_read is None or len(steps) != 1:
            raise ValueError("Unexpected scope read dispatch")
        op, target = expected_read
        field = "username" if op == "get_account_status" else "target"
        if steps[0].operation != op or steps[0].params.get(field) != target:
            raise ValueError(
                f"{language}: selected the wrong operation or target for {op}"
            )
        expected_read = None
        return await execute(steps, inventory, client, user, language)

    report = {}
    with (
        patch.object(voice, "_is_voice_enabled", return_value=True),
        patch.object(voice, "_is_voice_feedback_enabled", return_value=False),
        patch.object(voice.voice_history, "record", AsyncMock()),
        patch.object(assistant_session._audit, "_safe_log_audit", AsyncMock()),
        patch.object(assistant_actions, "execute_reads", checked_read),
        patch.object(
            voice._engine,
            "select_account_read",
            side_effect=AssertionError("Unexpected account inference"),
        ),
        patch.object(
            voice._engine,
            "interpret_routine",
            side_effect=AssertionError("Unexpected full inference"),
        ),
    ):
        for index, (
            language,
            zone_question,
            choices,
            zone_words,
            account_question,
            account_words,
        ) in enumerate(_LIVE_SCOPE_SCENARIOS):
            timings: list[float] = []
            with patch("api.i18n.get_configured_language", return_value=language):
                for choice, scope, fields in zip(
                    choices,
                    ("subnets", "gateways"),
                    (("subnet", "subnet_v6"), ("default_gateway", "gateway_v6")),
                    strict=True,
                ):
                    identifier = uuid4()
                    _check_scope_clarification(
                        await ask(zone_question, identifier), language, zone_words
                    )
                    current = await scoped_conversation_id(request, admin, identifier)
                    foreign = await scoped_conversation_id(
                        other_login, admin, identifier
                    )
                    if current == foreign or assistant_session.direct_request(
                        choice, admin.username, foreign
                    ):
                        raise ValueError(
                            f"{language}: another login inherited zone context"
                        )
                    rows = _scope_read_data(
                        await ask(choice, identifier, read=("list_zones", scope)),
                        language,
                    )
                    expected = [
                        {
                            "id": row.zone_id,
                            "name": row.zone_name,
                            "ipv4": getattr(row, fields[0]),
                            "ipv6": getattr(row, fields[1]),
                        }
                        for row in zones
                    ]
                    if not isinstance(rows, list) or sorted(
                        rows, key=lambda row: row["id"]
                    ) != sorted(expected, key=lambda row: row["id"]):
                        raise ValueError(
                            f"{language}: zone addressing did not match saved data"
                        )

                for _ in range(5):
                    started = perf_counter()
                    reply = await ask(
                        account_questions(account["id"])[index],
                        uuid4(),
                        read=("get_account_status", account["id"]),
                    )
                    timings.append((perf_counter() - started) * 1000)
                    data = _scope_read_data(reply, language)
                    if not isinstance(data, dict) or data.get("is_active") is not (
                        not account["disabled"]
                    ):
                        raise ValueError(
                            f"{language}: account status did not match saved data"
                        )

                _check_scope_clarification(
                    await ask(account_question, uuid4()), language, account_words
                )
            report[language] = {
                "named_account_handler_ms": _timing_report(timings),
                "first_named_account_handler_ms": round(timings[0], 3),
                "zone_address_followups": len(choices),
                "zones_per_followup": len(zones),
                "cross_login_isolation_checks": len(choices),
                "clarifications": len(choices) + 1,
            }
    return report


@dataclass(frozen=True)
class _DnsAuditSubject:
    scope: str
    target: str
    name: str
    mac: str | None = None

    @property
    def dispatch(self) -> tuple[str, str, str | None]:
        return self.scope, self.target, self.mac

    def matches(self, assignment: CustomListAssignment) -> bool:
        from api.network.dns_filter.device_keys import normalize_device_key

        if self.scope != assignment.scope.value or assignment.target is None:
            return False
        if self.mac is None:
            return self.target == assignment.target
        return assignment.target in {
            normalize_device_key(self.target),
            normalize_device_key(self.mac),
        }


async def _dns_audit_reference(
    subject: _DnsAuditSubject, rows: list[CustomListAssignment]
) -> dict:
    from api.core.database import db
    from api.core.database_keys import DatabaseKeys

    selected = [row for row in rows if subject.matches(row)]
    visible = selected[:8]
    keys = [
        (
            DatabaseKeys.dns_list_source_key(row.source_id)
            if row.source_id
            else DatabaseKeys.dns_custom_list_key(row.list_id or "")
        )
        for row in visible
    ]
    records = await db.mget_primary(keys) if keys else []
    preview = []
    for row, record in zip(visible, records, strict=True):
        label = record.get("name") if isinstance(record, dict) else None
        preview.append(
            {
                "name": (
                    " ".join(label.split())[:100] if isinstance(label, str) else None
                ),
                "kind": "feed" if row.source_id else "named",
                "enabled": row.enabled,
                "action": row.action.value,
                "priority": row.priority,
            }
        )
    enabled = sum(row.enabled for row in selected)
    return {
        "scope": subject.scope,
        "name": " ".join(subject.name.split())[:100],
        "total": len(selected),
        "enabled": enabled,
        "disabled": len(selected) - enabled,
        "preview": preview,
        "preview_limited": len(selected) > len(visible),
        "names_available": all(row["name"] for row in preview),
    }


def _check_dns_scope_data(reply: dict, expected: dict, case: str) -> None:
    data = _scope_read_data(reply, case)
    fields = (
        sorted(
            field
            for field in data.keys() | expected.keys()
            if field not in data
            or field not in expected
            or json.dumps(data[field], sort_keys=True)
            != json.dumps(expected[field], sort_keys=True)
        )
        if isinstance(data, dict)
        else ["data"]
    )
    if fields:
        raise ValueError(
            f"{case}: DNS assignment evidence differs ({', '.join(fields)})"
        )


async def _dns_audit_subjects(
    rows: list[CustomListAssignment],
) -> list[_DnsAuditSubject]:
    from api.admin.voice.assistant_context import load_inventory, read_primary_user_rows
    from api.auth.roles.store import role_store
    from api.network.zones.manager import zone_manager

    await zone_manager.soft_initialize(read_only=True)
    inventory, zones, users, roles = await asyncio.gather(
        load_inventory(read_only=True),
        zone_manager.list_primary_zone_definitions(),
        read_primary_user_rows(),
        role_store.list_roles(require_complete=True),
    )
    candidates = {
        "zone": [_DnsAuditSubject("zone", row.zone_id, row.zone_name) for row in zones],
        "role": [_DnsAuditSubject("role", row.slug, row.name) for row in roles],
        "user": [_DnsAuditSubject("user", row["id"], row["name"]) for row in users],
        "device": [
            _DnsAuditSubject("device", row["id"], row["name"], row["mac"])
            for row in inventory.devices
            if row.get("mac") and row.get("name")
        ],
    }
    selected = []
    for scope, subjects in candidates.items():
        if not subjects:
            raise ValueError(f"The DNS scope audit requires a configured {scope}")
        selected.append(
            next(
                (subject for subject in subjects if any(map(subject.matches, rows))),
                subjects[0],
            )
        )
    return selected


async def _verify_live_dns_assignment_scope() -> dict:
    from api.admin.routes import voice
    from api.admin.voice import assistant_actions, assistant_session
    from api.admin.voice.session_scope import scoped_conversation_id
    from api.network.dns_filter.manager import dns_filter_manager

    rows = await dns_filter_manager.list_assignments(primary_only=True)
    subjects = await _dns_audit_subjects(rows)
    admin, request = _fixture_admin_request(sid="dns-assignment-audit")
    _, other_login = _fixture_admin_request(sid="dns-assignment-audit")
    other_login.state.verified_passkey_claims["auth_proof_id"] = "second"
    expected: _DnsAuditSubject | None = None
    execute = assistant_actions.execute_reads

    async def check_dispatch(steps, inventory, client, user, language):
        nonlocal expected
        if expected is None or len(steps) != 1:
            raise ValueError("Unexpected DNS assignment dispatch")
        step = steps[0]
        identity = tuple(step.params.get(field) for field in ("scope", "target", "mac"))
        if (
            step.operation != "get_scoped_dns_list_assignments"
            or identity != expected.dispatch
        ):
            raise ValueError(
                f"{language}/{expected.scope}: wrong DNS assignment dispatch"
            )
        expected = None
        return await execute(steps, inventory, client, user, language)

    async def ask(prompt: str, identifier: UUID) -> dict:
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            request,
            admin,
        )

    report: dict = {}
    with (
        patch.object(voice, "_is_voice_enabled", return_value=True),
        patch.object(voice, "_is_voice_feedback_enabled", return_value=False),
        patch.object(voice.voice_history, "record", AsyncMock()),
        patch.object(assistant_session._audit, "_safe_log_audit", AsyncMock()),
        patch.object(assistant_actions, "execute_reads", check_dispatch),
    ):
        for language, template, labels, words in (
            (
                "pl",
                "Które listy DNS zapisano dla {}?",
                ("strefy", "roli", "konta", "urządzenia"),
                ("strefę", "urządzenie", "konto", "rolę"),
            ),
            (
                "en",
                "Which DNS lists were assigned directly to {}?",
                ("zone", "role", "account", "device"),
                ("zone", "device", "account", "role"),
            ),
        ):
            answers = (
                ("Strefa", "Rola", "Konto", "Urządzenie")
                if language == "pl"
                else labels
            )
            timings: dict[str, list[float]] = {
                "direct": [],
                "clarification": [],
                "followup": [],
            }
            nonempty = 0
            with patch("api.i18n.get_configured_language", return_value=language):
                async with voice._voice_job:
                    for subject, label, answer in zip(
                        subjects, labels, answers, strict=True
                    ):
                        case = f"{language}/{subject.scope}"
                        identifier = uuid4()
                        alias = subject.mac or subject.target
                        saved = await _dns_audit_reference(subject, rows)
                        nonempty += bool(saved["total"])
                        expected = subject
                        started = perf_counter()
                        direct = await ask(
                            template.format(f'{label} "{alias}"'), uuid4()
                        )
                        timings["direct"].append((perf_counter() - started) * 1000)
                        _check_dns_scope_data(direct, saved, case)
                        if expected is not None:
                            raise ValueError(f"{case}: missing direct DNS dispatch")

                        started = perf_counter()
                        clarification = await ask(
                            template.format(f'"{alias}"'), identifier
                        )
                        timings["clarification"].append(
                            (perf_counter() - started) * 1000
                        )
                        _check_scope_clarification(clarification, case, words)
                        other = await scoped_conversation_id(
                            other_login, admin, identifier
                        )
                        if assistant_session.direct_request(
                            answer, admin.username, other
                        ):
                            raise ValueError(
                                f"{case}: another login inherited the DNS subject"
                            )
                        expected = subject
                        started = perf_counter()
                        followup = await ask(answer, identifier)
                        timings["followup"].append((perf_counter() - started) * 1000)
                        _check_dns_scope_data(followup, saved, case)
                        if expected is not None:
                            raise ValueError(f"{case}: missing DNS follow-up dispatch")
            report[language] = {
                **{step: _timing_report(times) for step, times in timings.items()},
                "nonempty_subjects": nonempty,
                "cross_login_isolation_checks": len(subjects),
            }
    if rows != await dns_filter_manager.list_assignments(primary_only=True):
        raise ValueError("DNS assignments changed during the live comparison")
    return report


def verify(
    root: Path,
    manifest: dict[str, Any],
    *,
    live_wan: bool = False,
    live_lan: bool = False,
    live_admin_wan_pid: int | None = None,
    observed_lan_peer: IPv4Address | None = None,
    status_dispatch: bool = False,
    change_dispatch: bool = False,
    live_redis: bool = False,
    live_website_diagnostics: bool = False,
    live_conversation_scope: bool = False,
    live_dns_assignment_scope: bool = False,
) -> dict:
    if live_website_diagnostics and observed_lan_peer is None:
        raise ValueError("Website diagnostics requires --observed-lan-peer")
    if "admin_rows" not in manifest:
        raise ValueError("Regenerate the assistant coverage manifest with prepare")
    admin_rows = manifest["admin_rows"]
    workflow_hashes = manifest.get("workflow_hashes", {})
    if any(
        path.as_posix() not in manifest["hashes"]
        and path.as_posix() not in workflow_hashes
        for path in _workflow_sources(admin_rows)
    ):
        raise ValueError("The manifest lacks an administrative workflow source hash")
    checked = _verify_hashes(root, manifest["hashes"], workflow_hashes)
    sys.path.insert(0, str(root))
    from api.core.process_bootstrap import bootstrap_environment

    logging.disable(logging.INFO)
    bootstrap_environment("voice-verification", logging.getLogger(__name__))
    if Counter(
        tuple(route) for row in admin_rows for route in row["routes"]
    ) != Counter(tuple(route) for route in manifest["routes"]["admin"]):
        raise ValueError(
            "The manifest crosswalk rows do not account for the admin routes"
        )
    route_counts, panel_routes, workflow_routes = _verify_routes(
        manifest["routes"], admin_rows
    )
    panel_routes["control_anchors"] = verify_panel_control_anchors(root)
    crosswalk = verify_admin_references(admin_rows, require_complete=True)
    workflow_routes["pending_registrations"] = (
        crosswalk["registrations_without_named_operation_view_or_panel_guidance"]
        - workflow_routes["registrations"]
        - crosswalk["registrations_with_explanation_only"]
    )
    workflow_routes["pending_get_registrations"] = (
        crosswalk["get_registrations_without_named_operation_view_or_panel_guidance"]
        - workflow_routes["get_registrations"]
        - crosswalk["get_registrations_with_explanation_only"]
    )
    examples, changes = _verify_examples(manifest["dashboard"])
    result = {
        "files": checked,
        "routes": route_counts,
        "admin_crosswalk": crosswalk,
        "admin_workflows": workflow_routes,
        "panel_routes": panel_routes,
        "registered_changes": changes,
        "examples": examples,
    }
    if (
        live_wan
        or live_lan
        or live_admin_wan_pid is not None
        or observed_lan_peer is not None
        or status_dispatch
        or change_dispatch
        or live_redis
        or live_conversation_scope
        or live_dns_assignment_scope
    ):
        asyncio.run(
            _verify_handlers(
                result,
                live_wan,
                live_lan,
                live_admin_wan_pid,
                status_dispatch,
                manifest["dashboard"] if change_dispatch else None,
                observed_lan_peer=observed_lan_peer,
                live_redis=live_redis,
                live_website_diagnostics=live_website_diagnostics,
                live_conversation_scope=live_conversation_scope,
                live_dns_assignment_scope=live_dns_assignment_scope,
            )
        )
    return result


async def _verify_handlers(
    result: dict,
    live_wan: bool,
    live_lan: bool,
    live_admin_wan_pid: int | None,
    status_dispatch: bool,
    change_examples: list[dict[str, str]] | None,
    *,
    observed_lan_peer: IPv4Address | None = None,
    live_redis: bool = False,
    live_website_diagnostics: bool = False,
    live_conversation_scope: bool = False,
    live_dns_assignment_scope: bool = False,
) -> None:
    if status_dispatch:
        result["fixture_status_dispatch"] = await verify_status_dispatch()
        result["fixture_prepared_read_dispatch"] = await verify_prepared_read_dispatch()
        result["fixture_information_dispatch"] = await verify_information_dispatch()
    if change_examples is not None:
        result["fixture_change_dispatch"] = await verify_change_dispatch(
            change_examples
        )
    if (
        live_wan
        or live_lan
        or live_admin_wan_pid is not None
        or observed_lan_peer is not None
        or live_redis
        or live_conversation_scope
        or live_dns_assignment_scope
    ):
        started = perf_counter()
        collected = gc.collect()
        result["fixture_cleanup"] = {
            "collected_objects": collected,
            "elapsed_ms": round((perf_counter() - started) * 1000, 3),
        }
    if live_wan or live_lan:
        result.update(await _verify_live_wan(include_lan=live_lan))
    if live_admin_wan_pid is not None:
        result["live_admin_wan_access"] = await verify_live_admin_wan(
            live_admin_wan_pid
        )
    if observed_lan_peer is not None:
        result["observed_lan_peer_to_wan"] = await _verify_observed_lan_peer(
            observed_lan_peer
        )
        if live_website_diagnostics:
            result["live_website_diagnostics"] = await _verify_website_diagnostics(
                observed_lan_peer
            )
    if live_redis:
        result["live_redis"] = await _verify_live_redis()
    if live_conversation_scope:
        result["live_conversation_scope"] = await _verify_live_conversation_scope()
    if live_dns_assignment_scope:
        result["live_dns_assignment_scope"] = await _verify_live_dns_assignment_scope()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "prepare", help="Write the checkout's expected manifest as JSON"
    )
    for name, description in (
        (
            "verify-persistence",
            "Require signed boot archive files to match the manifest",
        ),
        (
            "deployment-status",
            "Report installed and signed startup differences from the manifest",
        ),
    ):
        boot = commands.add_parser(name, help=description)
        boot.add_argument("manifest", type=Path)
        boot.add_argument("--archive", required=True, type=Path)
        boot.add_argument("--public-key", required=True, type=Path)
        boot.add_argument(
            "--signature", type=Path, help="Defaults to ARCHIVE.slhdsa.sig"
        )
    check = commands.add_parser("verify", help="Check a local or installed GADNET tree")
    check.add_argument("manifest", type=Path)
    check.add_argument(
        "--live-wan",
        action="store_true",
        help="Compare the device-to-WAN conversation with the router's active IPv4 interface",
    )
    check.add_argument(
        "--live-lan",
        action="store_true",
        help="Also compare the router LAN address and LAN-to-WAN follow-ups with the kernel",
    )
    check.add_argument(
        "--live-admin-wan-pid",
        type=int,
        help="Compare admin WAN replies with the running API process and firewall",
    )
    check.add_argument(
        "--observed-lan-peer",
        type=IPv4Address,
        help="Compare the actual LAN client's IPv4 address with Redis, the neighbor table, and the subsequent WAN reply",
    )
    check.add_argument(
        "--status-dispatch",
        action="store_true",
        help="Exercise read and informational handlers with fixtures while the voice model is busy",
    )
    check.add_argument(
        "--change-dispatch",
        action="store_true",
        help="Exercise change confirmation and session isolation with fixture actions",
    )
    check.add_argument(
        "--live-redis",
        action="store_true",
        help="Exercise both languages against the router's primary Redis connection",
    )
    check.add_argument(
        "--live-conversation-scope",
        action="store_true",
        help="Exercise named accounts, zone address clarification, and login isolation against the router",
    )
    check.add_argument(
        "--live-dns-assignment-scope",
        action="store_true",
        help="Check direct and clarified DNS assignment reads against primary Redis",
    )
    check.add_argument(
        "--live-website-diagnostics",
        action="store_true",
        help="Compare short website diagnostics and login isolation for the observed LAN peer",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        if args.command == "prepare":
            result = prepare(root)
        elif args.command in {"verify-persistence", "deployment-status"}:
            boot_args = (
                args.archive,
                args.public_key,
                args.signature
                or args.archive.with_name(args.archive.name + ".slhdsa.sig"),
                json.loads(args.manifest.read_text(encoding="utf-8")),
            )
            result = (
                verify_persistence(*boot_args)
                if args.command == "verify-persistence"
                else deployment_status(root, *boot_args)
            )
        else:
            result = verify(
                root,
                json.loads(args.manifest.read_text(encoding="utf-8")),
                live_wan=args.live_wan,
                live_lan=args.live_lan,
                live_admin_wan_pid=args.live_admin_wan_pid,
                observed_lan_peer=args.observed_lan_peer,
                status_dispatch=args.status_dispatch,
                change_dispatch=args.change_dispatch,
                live_redis=args.live_redis,
                live_website_diagnostics=args.live_website_diagnostics,
                live_conversation_scope=args.live_conversation_scope,
                live_dns_assignment_scope=args.live_dns_assignment_scope,
            )
    except (
        OSError,
        ValueError,
        EOFError,
        tarfile.TarError,
        zlib.error,
        subprocess.SubprocessError,
    ) as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
