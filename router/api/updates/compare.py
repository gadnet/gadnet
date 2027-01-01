from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace

from .models import SEVERITY_ORDER, CveReport, SbomComponent

__all__ = [
    "ComponentChange",
    "CveChange",
    "CveDelta",
    "SbomDelta",
    "cve_delta",
    "purl_identity",
    "sbom_delta",
    "surfaces_by_identity",
]


def purl_identity(purl: str) -> str:
    head = purl.split("?", 1)[0]
    if "@" in head:
        head = head.rsplit("@", 1)[0]
    return head


@dataclass(frozen=True, slots=True)
class CveChange:

    purl: str
    cve: str
    severity: str
    fixed_in: str | None = None
    urls: tuple[str, ...] = ()
    status: str = "affected"
    previous_status: str | None = None
    surfaces: tuple[str, ...] = ()

    @property
    def name(self) -> str:
        return purl_identity(self.purl).rsplit("/", 1)[-1] or self.purl


def _severity_sort(change: CveChange) -> tuple[int, str]:
    return (-SEVERITY_ORDER.get(change.severity, -1), change.cve)


@dataclass(frozen=True, slots=True)
class CveDelta:

    fixed: list[CveChange] = field(default_factory=list)
    introduced: list[CveChange] = field(default_factory=list)
    remaining: list[CveChange] = field(default_factory=list)
    reclassified: list[CveChange] = field(default_factory=list)
    system_fixed: list[CveChange] = field(default_factory=list)
    system_introduced: list[CveChange] = field(default_factory=list)
    comparable: bool = False
    scoped: bool = False


_ABSENT_STATUSES = frozenset({"fixed"})


def _findings(report: CveReport) -> dict[tuple[str, str], tuple[CveChange, bool]]:
    findings: dict[tuple[str, str], tuple[CveChange, bool]] = {}
    for purl, entries in report.vulnerabilities.items():
        for entry in entries:
            if entry.status in _ABSENT_STATUSES:
                continue
            key = (purl_identity(purl), entry.cve)
            actionable = entry.is_actionable
            previous = findings.get(key)
            if previous is not None and (previous[1] or not actionable):
                continue
            findings[key] = (
                CveChange(
                    purl=purl,
                    cve=entry.cve,
                    severity=entry.severity,
                    fixed_in=entry.fixed_in,
                    urls=tuple(entry.urls),
                    status=entry.effective_status,
                ),
                actionable,
            )
    return findings


def report_for_inventory(
    report: CveReport | None, components: Iterable[SbomComponent] | None
) -> CveReport | None:
    if report is None or report.scope != "package-history":
        return report
    if components is None:
        return None
    items = list(components)
    if any(c.inventory_status == "unverified" for c in items):
        return None
    purls = {c.purl for c in items}
    if report.scanned_purls is None or purls - set(report.scanned_purls):
        return None
    return report.model_copy(
        update={
            "vulnerabilities": {
                p: v for p, v in report.vulnerabilities.items() if p in purls
            }
        }
    )


def surfaces_by_identity(
    *inventories: Iterable[SbomComponent] | None,
) -> dict[str, frozenset[str]]:
    found: dict[str, set[str]] = {}
    for inventory in inventories:
        for component in inventory or ():
            found.setdefault(purl_identity(component.purl), set()).add(
                component.surface
            )
    return {identity: frozenset(s) for identity, s in found.items()}


def _with_surfaces(
    change: CveChange, surfaces: Mapping[str, frozenset[str]]
) -> CveChange:
    found = surfaces.get(purl_identity(change.purl), frozenset())
    return replace(change, surfaces=tuple(sorted(found)))


def cve_delta(
    base: CveReport | None,
    target: CveReport | None,
    *,
    surfaces: Mapping[str, frozenset[str]] | None = None,
    delivered_surfaces: frozenset[str] | None = None,
) -> CveDelta:
    if base is None or target is None:
        return CveDelta(comparable=False)
    where = surfaces or {}
    before = _findings(base)
    after = _findings(target)

    def delivered(change: CveChange) -> bool:
        if delivered_surfaces is None:
            return True
        found = where.get(purl_identity(change.purl), frozenset())
        return bool(found) and found <= delivered_surfaces

    fixed: list[CveChange] = []
    system_fixed: list[CveChange] = []
    introduced: list[CveChange] = []
    system_introduced: list[CveChange] = []
    remaining: list[CveChange] = []
    reclassified: list[CveChange] = []

    for key, (change, actionable) in before.items():
        if key in after or not actionable:
            continue
        (fixed if delivered(change) else system_fixed).append(change)

    for key, (change, actionable) in after.items():
        if key not in before:
            if actionable:
                bucket = introduced if delivered(change) else system_introduced
                bucket.append(change)
            continue
        old, was_actionable = before[key]
        if actionable and was_actionable:
            remaining.append(change)
        elif actionable != was_actionable:
            reclassified.append(replace(change, previous_status=old.status))

    def finish(changes: list[CveChange]) -> list[CveChange]:
        return sorted((_with_surfaces(c, where) for c in changes), key=_severity_sort)

    return CveDelta(
        fixed=finish(fixed),
        introduced=finish(introduced),
        remaining=finish(remaining),
        reclassified=finish(reclassified),
        system_fixed=finish(system_fixed),
        system_introduced=finish(system_introduced),
        comparable=True,
        scoped=delivered_surfaces is not None,
    )


@dataclass(frozen=True, slots=True)
class ComponentChange:

    name: str
    surface: str
    purl: str
    old_version: str | None = None
    new_version: str | None = None


@dataclass(frozen=True, slots=True)
class SbomDelta:

    added: list[ComponentChange] = field(default_factory=list)
    removed: list[ComponentChange] = field(default_factory=list)
    changed: list[ComponentChange] = field(default_factory=list)
    comparable: bool = False


def _by_identity(
    components: Iterable[SbomComponent],
) -> dict[tuple[str, str], SbomComponent]:
    keyed: dict[tuple[str, str], SbomComponent] = {}
    for component in components:
        keyed.setdefault((component.surface, purl_identity(component.purl)), component)
    return keyed


def _component_sort(change: ComponentChange) -> tuple[str, str]:
    return (change.surface, change.name.lower())


def sbom_delta(
    base: Iterable[SbomComponent] | None, target: Iterable[SbomComponent] | None
) -> SbomDelta:
    if base is None or target is None:
        return SbomDelta(comparable=False)
    before = _by_identity(base)
    after = _by_identity(target)
    if not before or not after:
        return SbomDelta(comparable=False)

    added = [
        ComponentChange(c.name, c.surface, c.purl, new_version=c.version)
        for k, c in after.items()
        if k not in before
    ]
    removed = [
        ComponentChange(c.name, c.surface, c.purl, old_version=c.version)
        for k, c in before.items()
        if k not in after
    ]
    changed = [
        ComponentChange(
            after[k].name,
            after[k].surface,
            after[k].purl,
            old_version=before[k].version,
            new_version=after[k].version,
        )
        for k in after.keys() & before.keys()
        if before[k].version != after[k].version
    ]
    return SbomDelta(
        added=sorted(added, key=_component_sort),
        removed=sorted(removed, key=_component_sort),
        changed=sorted(changed, key=_component_sort),
        comparable=True,
    )
