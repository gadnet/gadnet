from __future__ import annotations

import json
import logging
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path

from pydantic import ValidationError

from .models import CveReport, ReleaseInventory, validate_version

logger = logging.getLogger(__name__)

CANDIDATE_DIRNAME = "candidate"
SBOM_FILENAME = "sbom.json"
CVE_FILENAME = "cve-report.json"
STATUS_FILENAME = "status.json"


@dataclass
class CandidateStatus:

    version: str
    fetched_at: str
    sbom_error: str = ""
    cve_error: str = ""


def candidate_dir(staging_dir: str | Path) -> Path:
    return Path(staging_dir) / CANDIDATE_DIRNAME


def clear(staging_dir: str | Path) -> None:
    directory = candidate_dir(staging_dir)
    if directory.exists():
        shutil.rmtree(directory, ignore_errors=True)


def store(
    staging_dir: str | Path,
    *,
    version: str,
    fetched_at: str,
    inventory: ReleaseInventory | None,
    report: CveReport | None,
    sbom_error: str = "",
    cve_error: str = "",
) -> None:
    checked = validate_version(version, field="candidate version")
    clear(staging_dir)
    directory = candidate_dir(staging_dir)
    directory.mkdir(parents=True, exist_ok=True)
    if inventory is not None:
        (directory / SBOM_FILENAME).write_text(
            inventory.model_dump_json(), encoding="utf-8"
        )
    if report is not None:
        (directory / CVE_FILENAME).write_text(
            report.model_dump_json(by_alias=True), encoding="utf-8"
        )
    status = CandidateStatus(
        version=checked,
        fetched_at=fetched_at,
        sbom_error=sbom_error,
        cve_error=cve_error,
    )
    (directory / STATUS_FILENAME).write_text(
        json.dumps(asdict(status)), encoding="utf-8"
    )


def load_status(staging_dir: str | Path) -> CandidateStatus | None:
    path = candidate_dir(staging_dir) / STATUS_FILENAME
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return CandidateStatus(
            version=validate_version(str(raw["version"]), field="candidate version"),
            fetched_at=str(raw.get("fetched_at", "")),
            sbom_error=str(raw.get("sbom_error", "")),
            cve_error=str(raw.get("cve_error", "")),
        )
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError):
        logger.warning("Candidate status at %s is unreadable", path, exc_info=True)
        return None


def load_inventory(staging_dir: str | Path) -> ReleaseInventory | None:
    path = candidate_dir(staging_dir) / SBOM_FILENAME
    try:
        return ReleaseInventory.model_validate_json(path.read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, ValidationError):
        logger.warning("Candidate inventory at %s is unreadable", path, exc_info=True)
        return None


def load_report(staging_dir: str | Path) -> CveReport | None:
    path = candidate_dir(staging_dir) / CVE_FILENAME
    try:
        return CveReport.model_validate_json(path.read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, ValidationError):
        logger.warning("Candidate CVE report at %s is unreadable", path, exc_info=True)
        return None
