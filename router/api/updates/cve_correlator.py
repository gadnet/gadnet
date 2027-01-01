from __future__ import annotations

from dataclasses import dataclass, field

from .models import SEVERITY_ORDER, CveReport, SbomComponent, Vulnerability
from .sbom_local import LocalInventory


@dataclass(frozen=True)
class Finding:

    component: SbomComponent
    vulnerability: Vulnerability

    @property
    def severity(self) -> str:
        return self.vulnerability.severity

    @property
    def severity_rank(self) -> int:
        return self.vulnerability.severity_rank


@dataclass(frozen=True)
class CorrelationResult:

    findings: tuple[Finding, ...] = ()
    unknown: tuple[SbomComponent, ...] = ()
    matched_purls: int = 0
    report_version: str | None = None
    report_generated: str | None = None
    counts: dict[str, int] = field(default_factory=dict)
    suppressed: tuple[Finding, ...] = ()
    unknown_reasons: dict[str, str] = field(default_factory=dict)

    @property
    def total_actionable(self) -> int:
        return len(self.findings)

    @property
    def worst_severity(self) -> str | None:
        return _worst(self.findings)

    @property
    def suppressed_worst_severity(self) -> str | None:
        return _worst(self.suppressed)

    @property
    def suppressed_counts(self) -> dict[str, int]:
        return _count(self.suppressed)

    def at_least(self, severity: str) -> tuple[Finding, ...]:
        floor = SEVERITY_ORDER.get(severity.strip().lower(), 0)
        selected = [f for f in self.findings if f.severity_rank >= floor]
        return tuple(sorted(selected, key=lambda f: -f.severity_rank))


def _worst(findings: tuple[Finding, ...]) -> str | None:
    if not findings:
        return None
    return max(findings, key=lambda f: f.severity_rank).severity


def _count(findings: tuple[Finding, ...] | list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def _sorted(findings: list[Finding]) -> tuple[Finding, ...]:
    return tuple(
        sorted(
            findings,
            key=lambda f: (-f.severity_rank, f.component.purl, f.vulnerability.cve),
        )
    )


EMPTY_RESULT = CorrelationResult()


def correlate(inventory: LocalInventory, report: CveReport | None) -> CorrelationResult:
    if inventory.total == 0:
        return EMPTY_RESULT

    first_by_purl: dict[str, SbomComponent] = {}
    for component in inventory.components:
        first_by_purl.setdefault(component.purl, component)
    distinct = list(first_by_purl.values())

    if report is None:
        return CorrelationResult(
            findings=(),
            unknown=tuple(distinct),
            counts={},
            unknown_reasons={c.purl: "no_report" for c in distinct},
        )

    scanned = (
        frozenset(report.scanned_purls)
        if report.scanned_purls is not None
        else inventory.scanned_purls
    )
    findings: list[Finding] = []
    suppressed: list[Finding] = []
    unknown: list[SbomComponent] = []
    matched = 0
    reasons: dict[str, str] = {}

    for component in distinct:
        if (
            component.inventory_status == "unverified"
            or not component.has_resolvable_version
            or (scanned is not None and component.purl not in scanned)
        ):
            unknown.append(component)
            reasons[component.purl] = (
                "inventory_changed"
                if component.inventory_status == "unverified"
                else (
                    "no_version"
                    if not component.has_resolvable_version
                    else "outside_report"
                )
            )
            continue
        matched += 1
        seen_cves: set[str] = set()
        for vuln in report.vulnerabilities.get(component.purl, []):
            if vuln.cve in seen_cves:
                continue
            seen_cves.add(vuln.cve)
            if vuln.is_actionable:
                findings.append(Finding(component=component, vulnerability=vuln))
            elif vuln.is_suppressed:
                suppressed.append(Finding(component=component, vulnerability=vuln))

    return CorrelationResult(
        findings=_sorted(findings),
        unknown=tuple(unknown),
        matched_purls=matched,
        report_version=report.version,
        report_generated=report.generated.isoformat() if report.generated else None,
        counts=_count(findings),
        suppressed=_sorted(suppressed),
        unknown_reasons=reasons,
    )


def summarise(result: CorrelationResult) -> dict:
    total = result.matched_purls + len(result.unknown)
    affected = {f.component.purl for f in result.findings}
    suppressed = {f.component.purl for f in result.suppressed} - affected
    return {
        "total": result.total_actionable,
        "worst_severity": result.worst_severity,
        "counts": dict(result.counts),
        "matched_components": result.matched_purls,
        "affected_components": len(affected),
        "not_affected_components": len(suppressed),
        "no_known_vulnerabilities_components": result.matched_purls
        - len(affected)
        - len(suppressed),
        "unmatchable_components": len(result.unknown),
        "unique_components": total,
        "coverage_percent": (
            round(100 * result.matched_purls / total, 1) if total else None
        ),
        "unknown_reasons": {
            reason: sum(value == reason for value in result.unknown_reasons.values())
            for reason in (
                "no_report",
                "no_version",
                "outside_report",
                "inventory_changed",
            )
        },
        "report_version": result.report_version,
        "report_generated": result.report_generated,
        "suppressed_total": len(result.suppressed),
        "suppressed_worst_severity": result.suppressed_worst_severity,
        "suppressed_counts": result.suppressed_counts,
    }
