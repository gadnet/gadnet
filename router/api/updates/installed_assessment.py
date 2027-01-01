import logging
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from . import cve_correlator, runtime_sbom, sbom_local, state
from .models import CveReport

logger = logging.getLogger(__name__)
REPORT_MAX_AGE_DAYS_DEFAULT = 14


@dataclass(frozen=True)
class InstalledAssessment:
    report: CveReport | None
    result: cve_correlator.CorrelationResult
    age_days: int | None
    max_age_days: int
    update_state: state.UpdateState
    build_only_names: frozenset[str]
    inventory_available: bool
    observation_incomplete: bool

    @property
    def stale(self) -> bool:
        return self.age_days is not None and self.age_days > self.max_age_days


def load_running_report(staging: str, installed_version: str) -> CveReport | None:
    report = state.load_cve_report(staging)
    if report is not None and report.version != installed_version:
        logger.info(
            "Stored CVE report describes %s; the running release is %s",
            report.version,
            installed_version,
        )
        return None
    return report


def report_max_age_days() -> int:
    from ..core.config import _get_system_value

    raw = _get_system_value(
        "UPDATE_CVE_REPORT_MAX_AGE_DAYS", str(REPORT_MAX_AGE_DAYS_DEFAULT)
    )
    try:
        return max(1, int(str(raw).strip()))
    except (TypeError, ValueError):
        logger.warning("UPDATE_CVE_REPORT_MAX_AGE_DAYS=%r is not a number", raw)
        return REPORT_MAX_AGE_DAYS_DEFAULT


def report_age_days(report: CveReport | None, now: datetime) -> int | None:
    if report is None:
        return None
    generated = report.generated
    if generated.tzinfo is None:
        generated = generated.replace(tzinfo=UTC)
    return max(0, (now - generated).days)


def read_installed_assessment(
    staging: str,
    sbom_path: str,
    installed_version: str,
    *,
    retain_history: bool,
    component_name: str | None = None,
) -> InstalledAssessment:
    report = load_running_report(staging, installed_version)
    observed = runtime_sbom.observe_running_release(
        sbom_path, staging, installed_version, retain_history=retain_history
    )
    runtime = sbom_local.runtime_inventory(observed)
    selected = runtime
    if component_name is not None:
        target = component_name.casefold()
        selected = replace(
            runtime,
            components=tuple(
                c for c in runtime.components if c.name.casefold() == target
            ),
        )
    return InstalledAssessment(
        report=report,
        result=cve_correlator.correlate(selected, report),
        age_days=report_age_days(report, datetime.now(UTC)),
        max_age_days=report_max_age_days(),
        update_state=state.load(staging),
        build_only_names=frozenset(
            c.name for c in observed.components if c.surface == "pwa"
        )
        - {c.name for c in runtime.components},
        inventory_available=bool(runtime.components),
        observation_incomplete=bool(runtime.observation_error),
    )
