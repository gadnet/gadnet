#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import apk_version  # noqa: E402
from sbom_freshness import (  # noqa: E402
    SBOM_PREFIXES,
    stale_surfaces,
)
from sbom_vex_report import (  # noqa: E402
    VALID_STATUSES,
    apply_waivers,
    load_waivers,
    warn_stale_waivers,
)

REPO_ROOT = _SCRIPTS_DIR.parent

STATE_SCHEMA = 1

SEVERITY_RANK = {
    "unknown": -1,
    "negligible": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

ACTIONABLE_STATUSES = frozenset({"affected", "under_investigation"})

OPT_OUT_TOKEN = "no-autoheal"

MIN_PROTECTED_ROWS = 8

_VENDOR_HEADING_RE = re.compile(r"^#{2,6}\s+Vendor exceptions\s*$", re.IGNORECASE)
_BACKTICKED_RE = re.compile(r"`([^`]+)`")
_NOT_A_PACKAGE = ("pkgver", "pkgrel", "pkgname")

_PIN_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9._-]+)(?P<extras>\[[^\]]*\])?"
    r"(?P<op>==|>=|<=|~=|!=|>|<)(?P<ver>[^\s#]+)"
    r"(?P<gap>[ \t]*)(?P<comment>#.*)?$"
)

_STABLE_VERSION_RE = re.compile(r"^\d+(?:\.\d+)*$")


def _log(message: str) -> None:
    print(f"cve-autoheal: {message}", file=sys.stderr)


def _warn(message: str) -> None:
    print(f"cve-autoheal: WARNING: {message}", file=sys.stderr)


def normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.split("[", 1)[0]).strip().lower()


def is_stable_version(version: str) -> bool:
    return bool(_STABLE_VERSION_RE.match(version.strip()))


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.strip().split("."))


def version_at_least(current: str, wanted: str) -> bool:
    if not (is_stable_version(current) and is_stable_version(wanted)):
        return False
    a, b = version_key(current), version_key(wanted)
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) >= b + (0,) * (width - len(b))


def max_version(versions: list[str], *, scheme: str = "pep440") -> str | None:
    if scheme == "apk":
        return apk_version.newest(versions)
    stable = [v for v in versions if is_stable_version(v)]
    if not stable:
        return None
    return max(stable, key=version_key)


@dataclass(frozen=True)
class ProtectedRow:

    name: str
    site: str = ""
    form: str = ""
    rationale: str = ""
    revisit_by: str = ""
    source: str = "CLAUDE.md"


@dataclass(frozen=True)
class Candidate:

    purl: str
    surface: str
    name: str
    installed: str
    severity: str
    fixed_in: str
    cves: tuple[str, ...]


@dataclass(frozen=True)
class Applied:
    surface: str
    pin_site: str
    name: str
    from_version: str
    to_version: str
    target_source: str
    severity: str
    fixed_in: str
    driven_by: tuple[str, ...]
    realigned: bool

    def as_dict(self, run: str) -> dict[str, Any]:
        return {
            "surface": self.surface,
            "pin_site": self.pin_site,
            "name": self.name,
            "from": self.from_version,
            "to": self.to_version,
            "target_source": self.target_source,
            "severity": self.severity,
            "fixed_in": self.fixed_in,
            "driven_by": list(self.driven_by),
            "realigned": self.realigned,
            "run": run,
        }


@dataclass(frozen=True)
class Refusal:
    surface: str
    name: str
    reason: str
    severity: str = "unknown"
    cves: tuple[str, ...] = ()
    detail: str = ""
    action: str = ""
    purl: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "surface": self.surface,
            "name": self.name,
            "reason": self.reason,
            "severity": self.severity,
            "cves": list(self.cves),
            "detail": self.detail,
            "action": self.action,
            "purl": self.purl,
        }


@dataclass
class HealPlan:
    applied: list[Applied] = field(default_factory=list)
    refused: list[Refusal] = field(default_factory=list)
    waived: list[dict[str, str]] = field(default_factory=list)
    below_threshold: int = 0
    requirements_text: str | None = None


def parse_vendor_exceptions(text: str) -> dict[str, ProtectedRow]:
    rows: dict[str, ProtectedRow] = {}
    lines = text.splitlines()
    start = next(
        (i for i, line in enumerate(lines) if _VENDOR_HEADING_RE.match(line.strip())),
        None,
    )
    if start is None:
        return rows

    seen_row = False
    for line in lines[start + 1 :]:
        stripped = line.strip()
        if stripped.startswith("#"):
            break
        if not stripped.startswith("|"):
            if seen_row and stripped:
                break
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 5:
            continue
        if set(cells[0].replace(" ", "")) <= {"-", ":"}:
            continue
        if cells[0].lower() == "pin":
            continue
        seen_row = True

        primary: str | None = None
        for token in _BACKTICKED_RE.findall(cells[0]):
            token = token.strip()
            if token.startswith(_NOT_A_PACKAGE):
                continue
            if token.startswith("-") and primary:
                name = f"{primary}{re.split(r'[=<>~( ]', token, maxsplit=1)[0]}"
            else:
                name = re.split(r"[=<>~( ]", token, maxsplit=1)[0].strip()
                if not name:
                    continue
                if not name.endswith("*"):
                    primary = name
            if not name:
                continue
            rows[name] = ProtectedRow(
                name=name,
                site=cells[1],
                form=cells[2],
                rationale=_first_sentence(cells[3]),
                revisit_by=cells[4].replace("*", "").strip(),
            )
    return rows


def _first_sentence(cell: str) -> str:
    plain = re.sub(r"\s+", " ", cell.replace("**", "")).strip()
    match = re.match(r"^(.{0,200}?\.)(?:\s|$)", plain)
    return match.group(1) if match else plain[:200]


def apkbuild_package_names(build_lib: Path) -> dict[str, ProtectedRow]:
    found: dict[str, ProtectedRow] = {}
    for apkbuild in sorted(build_lib.glob("*/APKBUILD")):
        try:
            text = apkbuild.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        try:
            site = str(apkbuild.relative_to(REPO_ROOT)).replace("\\", "/")
        except ValueError:
            site = apkbuild.as_posix()
        pkgname = ""
        match = re.search(r"^pkgname=\"?([A-Za-z0-9._+-]+)\"?", text, re.MULTILINE)
        if match:
            pkgname = match.group(1)
            found[pkgname] = ProtectedRow(
                name=pkgname,
                site=site,
                form="local build replacement",
                rationale=(
                    "this repo builds the package itself; the mirror's build may "
                    "lack the compile-time options GADNET depends on"
                ),
                source="APKBUILD",
            )
        subs = re.search(r"^subpackages=\"([^\"]*)\"", text, re.MULTILINE)
        if subs:
            for entry in subs.group(1).split():
                name = entry.split(":", 1)[0].replace("$pkgname", pkgname)
                name = name.replace("${pkgname}", pkgname).strip()
                if name:
                    found.setdefault(
                        name,
                        ProtectedRow(
                            name=name,
                            site=site,
                            form="local build replacement (subpackage)",
                            rationale=f"subpackage of the locally built {pkgname}",
                            source="APKBUILD",
                        ),
                    )
    return found


def protected_apk_pins(
    claude_md: Path, build_lib: Path
) -> tuple[dict[str, ProtectedRow], list[str], bool]:
    try:
        text = claude_md.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    table = parse_vendor_exceptions(text)
    prefixes = sorted(
        {name[:-1] for name in table if name.endswith("*") and len(name) > 1}
    )
    exact = {name: row for name, row in table.items() if not name.endswith("*")}
    readable = len(exact) >= MIN_PROTECTED_ROWS
    for name, row in apkbuild_package_names(build_lib).items():
        exact.setdefault(name, row)
    return exact, prefixes, readable


def apk_pin_manifest_text(build_lib: Path, package_requirements: Path) -> str:
    parts = []
    for path in (build_lib / "alpine-packages.sh", package_requirements):
        try:
            parts.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return "\n".join(parts)


def names_an_apk_pin(name: str, manifest_text: str) -> bool:
    if not manifest_text:
        return True
    pattern = rf"(?<![\w.+-]){re.escape(name)}(?![\w.+-])"
    return re.search(pattern, manifest_text) is not None


def protected_row_for(
    name: str, exact: dict[str, ProtectedRow], prefixes: list[str]
) -> ProtectedRow | None:
    row = exact.get(name)
    if row is not None:
        return row
    for prefix in prefixes:
        if name.startswith(prefix):
            return ProtectedRow(
                name=name,
                site="CLAUDE.md vendor exceptions",
                form="sibling of a pinned package",
                rationale=f"matches the protected {prefix}* family",
                revisit_by=exact.get(prefix.rstrip("-"), ProtectedRow("")).revisit_by,
            )
    return None


def route_purl(purl: str) -> tuple[str, str, str]:
    body = purl.split("?", 1)[0]
    if "@" in body:
        head, _, version = body.rpartition("@")
    else:
        head, version = body, ""
    version = version.lstrip("v")
    if head.startswith("pkg:pypi/"):
        return "python", head[len("pkg:pypi/") :], version
    if head.startswith("pkg:apk/"):
        return "alpine", head.split("/")[-1], version
    if head.startswith("pkg:golang/"):
        return "golang", head[len("pkg:golang/") :], version
    if head.startswith("pkg:npm/"):
        return "npm", head[len("pkg:npm/") :], version
    return "other", head.split("/")[-1], version


def load_report(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("vulnerabilities"), dict):
        raise ValueError(
            f"{path.name} is not a CVE report (no 'vulnerabilities' object); "
            "regenerate it with scripts/sbom_vex_report.py"
        )
    return raw


def current_image_report(report: dict[str, Any], artifacts: Path) -> dict[str, Any]:
    if report.get("scope") != "package-history":
        return report
    version = report.get("version", "")
    inventory = json.loads(
        (artifacts / f"sbom-condensed-{version}.json").read_text(encoding="utf-8")
    )
    current = {c["purl"] for c in inventory["components"]}
    scanned = set(report.get("scanned_purls") or [])
    if not current or current - scanned:
        raise ValueError("historical report does not cover the current image")
    return {
        **report,
        "vulnerabilities": {
            p: v for p, v in report["vulnerabilities"].items() if p in current
        },
    }


def vendored_owner(purl: str, alpine_sbom: Path | None) -> str:
    if alpine_sbom is None or not alpine_sbom.is_file():
        return ""
    try:
        doc = json.loads(alpine_sbom.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    for component in doc.get("components", []) or []:
        if str(component.get("purl", "")) != purl:
            continue
        path = main_module = ""
        for prop in component.get("properties", []) or []:
            key = str(prop.get("name", ""))
            if key.endswith(":path") and not path:
                path = str(prop.get("value", ""))
            elif key.endswith("mainModule"):
                main_module = str(prop.get("value", ""))
        if path and main_module:
            return f"{path} (main module {main_module})"
        return path or main_module
    return ""


DEFERRED_REASON = "stale-sbom"

UNACTIONABLE_REASONS = frozenset({"no-fix-upstream"})

SETTLED_BY_REBUILD_REASONS = frozenset(
    {
        "apk-floor-already-newest",
        "apk-transitive-no-pin-site",
        "candidate-not-stable",
        "surface-disabled",
        "vendored-in-apk",
    }
)


HISTORY_KEEP = 10


def write_history(
    history_dir: Path,
    filename: str,
    text: str,
    prefix: str,
    keep: int = HISTORY_KEEP,
) -> None:
    history_dir.mkdir(parents=True, exist_ok=True)
    (history_dir / filename).write_text(text, encoding="utf-8", newline="\n")
    family = sorted(history_dir.glob(f"{prefix}*.md"))
    for stale in family[: max(0, len(family) - keep)]:
        stale.unlink()


def sbom_purls(path: Path) -> set[str]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    found = set()
    for component in doc.get("components", []) or []:
        purl = str(component.get("purl", ""))
        if purl:
            found.add(purl)
    return found


def deferrable_purls(root: Path, version: str, stale: dict[str, str]) -> dict[str, str]:
    if not stale:
        return {}
    artifacts = root / "artifacts"
    fresh: set[str] = set()
    deferrable: dict[str, str] = {}
    for prefix in SBOM_PREFIXES:
        purls = sbom_purls(artifacts / f"{prefix}-{version}.json")
        if prefix in stale:
            for purl in purls:
                deferrable.setdefault(purl, stale[prefix])
        else:
            fresh |= purls
    return {purl: why for purl, why in deferrable.items() if purl not in fresh}


def defer_stale_refusals(plan: HealPlan, deferrable: dict[str, str]) -> int:
    if not deferrable:
        return 0
    rewritten: list[Refusal] = []
    deferred = 0
    for refusal in plan.refused:
        why = deferrable.get(refusal.purl) if refusal.purl else None
        if why is None:
            rewritten.append(refusal)
            continue
        deferred += 1
        rewritten.append(
            replace(
                refusal,
                reason=DEFERRED_REASON,
                detail=(
                    f"would be {refusal.reason}, but this finding appears only "
                    f"in {why} — it describes the image the LAST build produced"
                ),
                action=(
                    "nothing by hand: Phase 11 regenerates the SBOM from the "
                    "chroot and Phase 11.5 re-takes the verdict on it"
                ),
            )
        )
    plan.refused = rewritten
    return deferred


def select_candidates(
    report: dict[str, Any], *, min_severity: set[str]
) -> tuple[list[Candidate], list[Refusal], list[dict[str, str]], int]:
    candidates: list[Candidate] = []
    refusals: list[Refusal] = []
    waived: list[dict[str, str]] = []
    below = 0

    for purl, findings in sorted((report.get("vulnerabilities") or {}).items()):
        surface, name, installed = route_purl(purl)
        fixes: list[str] = []
        cves: list[str] = []
        worst = "unknown"
        no_fix: list[str] = []
        for finding in findings or []:
            severity = str(finding.get("severity", "unknown")).lower()
            status = str(finding.get("status", "affected")).lower()
            cve = str(finding.get("cve", "")).strip()
            if severity not in min_severity:
                below += 1
                continue
            if status not in ACTIONABLE_STATUSES:
                waived.append(
                    {
                        "name": name,
                        "cve": cve,
                        "status": status,
                        "justification": str(finding.get("justification", "")),
                        "review_by": str(finding.get("review_by", "")),
                    }
                )
                continue
            if SEVERITY_RANK.get(severity, -1) > SEVERITY_RANK.get(worst, -1):
                worst = severity
            fixed_in = finding.get("fixed_in")
            if not fixed_in:
                no_fix.append(cve)
                continue
            fixes.append(str(fixed_in))
            cves.append(cve)

        if no_fix:
            refusals.append(
                Refusal(
                    surface=surface,
                    purl=purl,
                    name=name,
                    reason="no-fix-upstream",
                    severity=worst,
                    cves=tuple(sorted(no_fix)),
                    detail="the advisory names no fixed version",
                    action=(
                        "record a waiver per docs/security/sbom-operator.md "
                        "§Triage, or drop the component"
                    ),
                )
            )
        if not fixes:
            continue
        target = max_version(fixes, scheme="apk" if surface == "alpine" else "pep440")
        if target is None:
            refusals.append(
                Refusal(
                    surface=surface,
                    purl=purl,
                    name=name,
                    reason="candidate-not-stable",
                    severity=worst,
                    cves=tuple(sorted(cves)),
                    detail=f"fixed_in values are not plain releases: {sorted(set(fixes))}",
                    action="bump by hand after reading the advisory",
                )
            )
            continue
        candidates.append(
            Candidate(
                purl=purl,
                surface=surface,
                name=name,
                installed=installed,
                severity=worst,
                fixed_in=target,
                cves=tuple(sorted(set(cves))),
            )
        )
    return candidates, refusals, waived, below


def pypi_versions(name: str, *, json_dir: Path | None, timeout: float = 15.0) -> Any:
    if json_dir is not None:
        path = json_dir / f"{normalize_dist_name(name)}.json"
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
    url = f"https://pypi.org/pypi/{normalize_dist_name(name)}/json"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError, ValueError):
        return None


def resolve_target(
    candidate: Candidate, *, mode: str, json_dir: Path | None
) -> tuple[str, str, str]:
    doc = pypi_versions(candidate.name, json_dir=json_dir)
    if doc is None:
        return "", "", "pypi-unreachable"
    releases = doc.get("releases") or {}
    if mode == "latest":
        version = str((doc.get("info") or {}).get("version") or "")
        if not version:
            return "", "", "pypi-unreachable"
        if not is_stable_version(version):
            return "", "", "candidate-not-stable"
        return version, "pypi-latest", ""
    version = candidate.fixed_in
    if releases and version not in releases:
        return "", "", "fix-not-on-pypi"
    return version, "advisory-fixed-in", ""


def bump_requirement_pin(
    text: str, name: str, new_version: str
) -> tuple[str, dict[str, Any]]:
    wanted = normalize_dist_name(name)
    lines = text.splitlines(keepends=True)
    matches: list[tuple[int, re.Match[str]]] = []
    for index, line in enumerate(lines):
        match = _PIN_RE.match(line.rstrip("\r\n"))
        if match and normalize_dist_name(match.group("name")) == wanted:
            matches.append((index, match))

    if not matches:
        return text, {"ok": False, "reason": "pin-site-not-found"}
    if len(matches) > 1:
        sites = ", ".join(str(i + 1) for i, _ in matches)
        return text, {
            "ok": False,
            "reason": "ambiguous-pin-site",
            "detail": f"lines {sites}",
        }

    index, match = matches[0]
    line_no = index + 1
    if match.group("op") != "==":
        return text, {
            "ok": False,
            "reason": "non-exact-pin",
            "detail": f"line {line_no} uses {match.group('op')}",
            "line": line_no,
        }
    comment = match.group("comment") or ""
    if OPT_OUT_TOKEN in comment:
        return text, {
            "ok": False,
            "reason": "pin-opted-out",
            "detail": f"line {line_no} carries {OPT_OUT_TOKEN}",
            "line": line_no,
        }

    old_version = match.group("ver")
    if old_version == new_version:
        return text, {
            "ok": False,
            "reason": "already-at-target",
            "detail": f"line {line_no} already pins {new_version}",
            "line": line_no,
        }
    if version_at_least(old_version, new_version):
        return text, {
            "ok": False,
            "reason": "already-at-latest",
            "detail": f"line {line_no} pins {old_version}, which is >= {new_version}",
            "line": line_no,
        }

    head = f"{match.group('name')}{match.group('extras') or ''}=="
    left_old = f"{head}{old_version}"
    left_new = f"{head}{new_version}"
    realigned = False
    if comment:
        hash_col = len(left_old) + len(match.group("gap") or "")
        pad = hash_col - len(left_new)
        if pad < 1:
            pad = 1
            realigned = True
        rebuilt = f"{left_new}{' ' * pad}{comment}"
    else:
        rebuilt = left_new

    eol = ""
    raw = lines[index]
    if raw.endswith("\r\n"):
        eol = "\r\n"
    elif raw.endswith("\n"):
        eol = "\n"
    lines[index] = rebuilt + eol
    return "".join(lines), {
        "ok": True,
        "line": line_no,
        "from": old_version,
        "to": new_version,
        "realigned": realigned,
    }


def requirements_invariant_holds(text: str) -> bool:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not re.match(r"^[A-Za-z0-9._-]+(\[[^\]]*\])?==", stripped):
            return False
    return True


def resolve_check_is_meaningful() -> bool:
    override = os.environ.get("CVE_AUTOHEAL_VERIFY_RESOLVE")
    if override is not None:
        return override not in {"0", "false", "no"}
    return sys.platform.startswith("linux")


def pip_resolves(
    text: str, *, python: str | None = None, enabled: bool | None = None
) -> tuple[bool, str]:
    if not (enabled if enabled is not None else resolve_check_is_meaningful()):
        return True, (
            f"unverified: {sys.platform} is not the target platform, so a host "
            "resolution would not describe the image (set "
            "CVE_AUTOHEAL_VERIFY_RESOLVE=1 to force it)"
        )
    interpreter = python or sys.executable
    with tempfile.TemporaryDirectory(prefix="cve-autoheal-") as tmp:
        candidate = Path(tmp) / "requirements.txt"
        candidate.write_text(text, encoding="utf-8", newline="\n")
        cmd = [
            interpreter,
            "-m",
            "pip",
            "install",
            "--dry-run",
            "--quiet",
            "--no-input",
            "--report",
            str(Path(tmp) / "report.json"),
            "-r",
            str(candidate),
        ]
        try:
            done = subprocess.run(  # noqa: S603
                cmd, capture_output=True, text=True, timeout=600, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return True, f"unverified: pip could not be run ({exc})"
    if done.returncode == 0:
        return True, "verified"
    tail = (done.stderr or done.stdout or "").strip().splitlines()
    if any("No module named pip" in line for line in tail):
        return True, "unverified: pip is not installed on this host"
    return False, "; ".join(tail[-3:])[:500]


def plan_heals(
    report: dict[str, Any],
    *,
    requirements_text: str,
    min_severity: set[str],
    surfaces: set[str],
    protected: dict[str, ProtectedRow],
    protected_prefixes: list[str],
    protected_readable: bool,
    attempts: dict[str, dict[str, Any]],
    target_mode: str = "fixed",
    pypi_json_dir: Path | None = None,
    alpine_sbom: Path | None = None,
    requirements_name: str = "requirements.txt",
    apk_manifest_text: str = "",
) -> HealPlan:
    candidates, refusals, waived, below = select_candidates(
        report, min_severity=min_severity
    )
    plan = HealPlan(refused=refusals, waived=waived, below_threshold=below)
    text = requirements_text

    for candidate in candidates:
        surface = candidate.surface

        if surface == "golang":
            owner = vendored_owner(candidate.purl, alpine_sbom)
            plan.refused.append(
                Refusal(
                    surface=surface,
                    purl=candidate.purl,
                    name=candidate.name,
                    reason="vendored-in-apk",
                    severity=candidate.severity,
                    cves=candidate.cves,
                    detail=(
                        f"compiled into {owner}"
                        if owner
                        else "compiled into a shipped binary"
                    ),
                    action=(
                        "no pin site in this repo; the fix arrives with a newer "
                        "Alpine package, or by dropping the package that "
                        "vendors it"
                    ),
                )
            )
            continue

        if surface == "alpine":
            if not protected_readable:
                plan.refused.append(
                    Refusal(
                        surface=surface,
                        purl=candidate.purl,
                        name=candidate.name,
                        reason="protected-set-unreadable",
                        severity=candidate.severity,
                        cves=candidate.cves,
                        detail=(
                            "the vendor-exception table in CLAUDE.md could not be "
                            "parsed (looked for a '#### Vendor exceptions' heading)"
                        ),
                        action=(
                            "restore the heading or the table; until then no apk "
                            "pin is touched"
                        ),
                    )
                )
                continue
            row = protected_row_for(candidate.name, protected, protected_prefixes)
            if row is not None:
                plan.refused.append(
                    Refusal(
                        surface=surface,
                        purl=candidate.purl,
                        name=candidate.name,
                        reason="vendor-exception",
                        severity=candidate.severity,
                        cves=candidate.cves,
                        detail=(
                            f"{row.form or 'pinned'} — {row.rationale} "
                            f"(site {row.site}"
                            + (
                                f", revisit by {row.revisit_by}"
                                if row.revisit_by
                                else ""
                            )
                            + ")"
                        ),
                        action=(
                            "raise it by hand together with its row, and rebuild: "
                            "a blind bump can drop a compile-time capability"
                        ),
                    )
                )
                continue
            pinned = names_an_apk_pin(candidate.name, apk_manifest_text)
            installed_at_least_fix = apk_version.at_least(
                candidate.installed, candidate.fixed_in
            )
            if installed_at_least_fix:
                detail = (
                    f"the SBOM records {candidate.installed}, which already "
                    f"satisfies {candidate.fixed_in}; the SBOM predates the fix"
                )
            else:
                detail = f"the fix is in {candidate.fixed_in}"
            plan.refused.append(
                Refusal(
                    surface=surface,
                    purl=candidate.purl,
                    name=candidate.name,
                    reason=(
                        "apk-floor-already-newest"
                        if pinned
                        else "apk-transitive-no-pin-site"
                    ),
                    severity=candidate.severity,
                    cves=candidate.cves,
                    detail=detail,
                    action=(
                        (
                            "nothing to rewrite: the pin is a >= floor, so this "
                            "rebuild installs the newest package the mirror offers"
                        )
                        if pinned
                        else (
                            "no pin site in this repo - installed as a transitive "
                            "apk dependency, so the rebuild is the heal; Phase 11.5 "
                            "judges it against the image"
                        )
                    ),
                )
            )
            continue

        if surface != "python" or "python" not in surfaces:
            plan.refused.append(
                Refusal(
                    surface=surface,
                    purl=candidate.purl,
                    name=candidate.name,
                    reason="surface-disabled",
                    severity=candidate.severity,
                    cves=candidate.cves,
                    detail=f"CVE_AUTOHEAL_SURFACES does not include {surface}",
                    action="enable the surface, or bump by hand",
                )
            )
            continue

        version, source, reason = resolve_target(
            candidate, mode=target_mode, json_dir=pypi_json_dir
        )
        if reason:
            plan.refused.append(
                Refusal(
                    surface=surface,
                    purl=candidate.purl,
                    name=candidate.name,
                    reason=reason,
                    severity=candidate.severity,
                    cves=candidate.cves,
                    detail=f"wanted {candidate.fixed_in}",
                    action="bump by hand, or re-run with network access",
                )
            )
            continue

        key = f"{surface}/{normalize_dist_name(candidate.name)}"
        previous = attempts.get(key) or {}
        if previous.get("last_to") == version:
            plan.refused.append(
                Refusal(
                    surface=surface,
                    purl=candidate.purl,
                    name=candidate.name,
                    reason="already-attempted",
                    severity=candidate.severity,
                    cves=candidate.cves,
                    detail=(
                        f"bumped to {version} on "
                        f"{previous.get('last_run', 'an earlier run')} and the "
                        "finding persists"
                    ),
                    action=(
                        "the fix is not in that release: triage it (waiver) or "
                        "find another remedy"
                    ),
                )
            )
            continue

        text, outcome = bump_requirement_pin(text, candidate.name, version)
        if not outcome.get("ok"):
            plan.refused.append(
                Refusal(
                    surface=surface,
                    purl=candidate.purl,
                    name=candidate.name,
                    reason=str(outcome.get("reason")),
                    severity=candidate.severity,
                    cves=candidate.cves,
                    detail=str(outcome.get("detail", "")) or f"wanted {version}",
                    action=_action_for(str(outcome.get("reason")), requirements_name),
                )
            )
            continue

        plan.applied.append(
            Applied(
                surface=surface,
                pin_site=f"{requirements_name}:{outcome['line']}",
                name=candidate.name,
                from_version=str(outcome["from"]),
                to_version=str(outcome["to"]),
                target_source=source,
                severity=candidate.severity,
                fixed_in=candidate.fixed_in,
                driven_by=candidate.cves,
                realigned=bool(outcome.get("realigned")),
            )
        )

    plan.requirements_text = text if plan.applied else None
    return plan


def _action_for(reason: str, requirements_name: str) -> str:
    return {
        "pin-site-not-found": (
            f"no pin in {requirements_name} matches this project; it is a "
            "transitive dependency — pin it explicitly or bump its parent"
        ),
        "ambiguous-pin-site": (
            f"{requirements_name} pins this project twice; remove the duplicate"
        ),
        "non-exact-pin": (
            f"{requirements_name} must use == (see its header); fix the pin"
        ),
        "pin-opted-out": f"remove '{OPT_OUT_TOKEN}' from the pin's comment to allow it",
        "already-at-latest": (
            "the pin is already at or above the fix — the committed SBOM is "
            "older than the pin; run scripts/sbom_regen_local.sh"
        ),
        "already-at-target": (
            "the pin already names this version; regenerate the SBOM so the "
            "report catches up"
        ),
    }.get(reason, "review by hand")


def load_state(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"schema": STATE_SCHEMA, "attempts": {}}
    if not isinstance(raw, dict):
        return {"schema": STATE_SCHEMA, "attempts": {}}
    raw.setdefault("attempts", {})
    if not isinstance(raw["attempts"], dict):
        raw["attempts"] = {}
    return raw


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(
        json.dumps(state, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    tmp.replace(path)


def _git_head(root: Path) -> str:
    try:
        done = subprocess.run(  # noqa: S603
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def _git_is_clean(root: Path, relative: str) -> bool | None:
    try:
        done = subprocess.run(  # noqa: S603
            [
                "git",
                "-C",
                str(root),
                "status",
                "--porcelain",
                "--",
                relative,
            ],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    return not done.stdout.strip()


def _severity_counts(items: list[Refusal]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    return counts


def render_report(
    plan: HealPlan,
    *,
    report_name: str,
    report_sha: str,
    finding_count: int,
    component_count: int,
    min_severity: set[str],
    surfaces: set[str],
    mode: str,
    version: str,
    git_head: str,
    resolvability: str,
    requirements_name: str,
) -> str:
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    order = sorted(min_severity, key=lambda s: -SEVERITY_RANK.get(s, -1))
    lines = [
        f"# CVE auto-heal — {today}",
        "",
        f"Input:      artifacts/{report_name}  ({finding_count} finding(s) / "
        f"{component_count} component(s), sha256 {report_sha[:12]})",
        f"Threshold:  {','.join(order)}      Surfaces: {','.join(sorted(surfaces))}"
        f"      Mode: {mode}",
        f"Build:      GADNET_VERSION {version}"
        + (f", git HEAD {git_head}" if git_head else ""),
        "",
    ]

    deferred = [r for r in plan.refused if r.reason == DEFERRED_REASON]
    blocking = [r for r in plan.refused if r.reason != DEFERRED_REASON]
    unfixable = [
        r
        for r in blocking
        if r.reason
        in {
            "vendored-in-apk",
            "no-fix-upstream",
            "vendor-exception",
            "surface-disabled",
        }
    ]
    counts = _severity_counts(blocking)
    critical_refused = counts.get("critical", 0)
    lines += [
        "## Cannot be fixed from this repo — read this first",
        "",
        f"{len(blocking)} at-threshold finding group(s) were refused; "
        f"{critical_refused} of them critical.",
    ]
    if unfixable:
        by_reason: dict[str, int] = {}
        for item in unfixable:
            by_reason[item.reason] = by_reason.get(item.reason, 0) + 1
        for reason, count in sorted(by_reason.items(), key=lambda kv: -kv[1]):
            lines.append(f"  {count} x {reason}")
    else:
        lines.append("  (none)")
    lines.append("")

    lines += [f"## Applied ({len(plan.applied)})", ""]
    if plan.applied:
        lines += [
            "| Surface | Pin site | Package | From | To | Target | Driven by | Severity |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for item in plan.applied:
            lines.append(
                f"| {item.surface} | {item.pin_site} | {item.name} | "
                f"{item.from_version} | {item.to_version} | {item.target_source} | "
                f"{', '.join(item.driven_by)} | {item.severity} |"
            )
        lines += [
            "",
            f"pip resolvability of the rewritten {requirements_name}: {resolvability}.",
            "",
            "Not verified in this run, by design. The SBOMs regenerated in Phase 11 "
            "are the proof and the next build's Phase 2.7 is the confirmation. "
            f"{requirements_name} is now ahead of artifacts/ — if this build does not "
            "reach Phase 11, run `bash scripts/sbom_regen_local.sh`.",
            "",
            f"**The rewrite above is not applied until requirements.lock follows "
            f"{requirements_name}.** The image installs the lock under "
            "`--require-hashes` (build-lib/python-packages.sh:111), so pip never "
            f"reads {requirements_name} on that path: an un-relocked bump ships the "
            "version the CVE was filed against, and the build still succeeds. "
            "Run `sh scripts/lock_regen.sh`. Phase 2.8 refuses to finish without it.",
        ]
    else:
        lines.append("Nothing was rewritten.")
    lines.append("")

    lines += [f"## Deferred to the post-build re-gate ({len(deferred)})", ""]
    if deferred:
        lines += [
            "These findings are about the image the LAST build produced: their "
            "component appears only in an SBOM this build regenerates in Phase "
            "11. They do not block Phase 2.9; Phase 11.5 re-takes the verdict "
            "on the regenerated SBOMs, where deferral is not available.",
            "",
            "| Surface | Package | CVE(s) | Sev | Would have been | Source |",
            "|---|---|---|---|---|---|",
        ]
        for item in sorted(
            deferred, key=lambda r: (-SEVERITY_RANK.get(r.severity, -1), r.name)
        ):
            cves = ", ".join(item.cves[:3]) + ("…" if len(item.cves) > 3 else "")
            lines.append(
                f"| {item.surface} | {item.name} | {cves} | {item.severity} | "
                f"{item.detail} | {item.purl} |"
            )
    else:
        lines.append("Nothing deferred: every SBOM matches its manifests.")
    lines.append("")

    lines += [f"## Refused ({len(blocking)})", ""]
    if blocking:
        lines += [
            "| Surface | Package | CVE(s) | Sev | Reason | What to do by hand |",
            "|---|---|---|---|---|---|",
        ]
        for item in sorted(
            blocking, key=lambda r: (-SEVERITY_RANK.get(r.severity, -1), r.name)
        ):
            cves = ", ".join(item.cves[:3]) + ("…" if len(item.cves) > 3 else "")
            detail = f"{item.reason}" + (f" ({item.detail})" if item.detail else "")
            lines.append(
                f"| {item.surface} | {item.name} | {cves} | {item.severity} | "
                f"{detail} | {item.action} |"
            )
    else:
        lines.append("Nothing was refused.")
    lines.append("")

    lines += [f"## Skipped by waiver ({len(plan.waived)})", ""]
    if plan.waived:
        lines += [
            "| Package | CVE | Status | Review by | Justification |",
            "|---|---|---|---|---|",
        ]
        for item in plan.waived:
            lines.append(
                f"| {item['name']} | {item['cve']} | {item['status']} | "
                f"{item.get('review_by', '')} | {item.get('justification', '')} |"
            )
    else:
        lines.append("No waivers applied to at-threshold findings.")
    lines += [
        "",
        f"{plan.below_threshold} finding(s) were below the threshold and not considered.",
        "",
    ]
    return "\n".join(lines)


def render_refused(refusals: list[Refusal], *, report_name: str) -> str:
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    lines = [
        f"# CVE auto-heal — refusals — {today}",
        "",
        f"From artifacts/{report_name}. Each row is an at-threshold finding group "
        "the healer would not act on. This file exists only while there are "
        "refusals; its presence is the signal.",
        "",
        "| Surface | Package | CVE(s) | Sev | Reason | Detail | What to do by hand |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in sorted(
        refusals, key=lambda r: (-SEVERITY_RANK.get(r.severity, -1), r.name)
    ):
        lines.append(
            f"| {item.surface} | {item.name} | {', '.join(item.cves)} | "
            f"{item.severity} | {item.reason} | {item.detail} | {item.action} |"
        )
    lines.append("")
    return "\n".join(lines)


EXIT_CLEAN = 0
EXIT_APPLIED = EXIT_CLEAN
EXIT_FAILED = 1
EXIT_BOOTSTRAP = 2
EXIT_NOTHING = 10
EXIT_DEFERRED = 11
EXIT_UNACTIONABLE = 12


def _severity_set(raw: str) -> set[str]:
    wanted = {part.strip().lower() for part in raw.split(",") if part.strip()}
    unknown = wanted - set(SEVERITY_RANK)
    if unknown:
        raise argparse.ArgumentTypeError(
            f"unknown severity {sorted(unknown)}; expected from {sorted(SEVERITY_RANK)}"
        )
    return wanted


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Raise dependency pins that a CVE report says have a fix."
    )
    parser.add_argument("--project-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--report", type=Path, help="artifacts/cve-<version>.json")
    parser.add_argument("--requirements", type=Path)
    parser.add_argument("--claude-md", type=Path)
    parser.add_argument("--build-lib", type=Path)
    parser.add_argument("--alpine-sbom", type=Path)
    parser.add_argument("--state", type=Path)
    parser.add_argument("--report-dir", type=Path)
    parser.add_argument("--waivers", type=Path)
    parser.add_argument(
        "--today",
        type=date.fromisoformat,
        default=None,
        help="Evaluate waiver expiry as of this ISO date (tests; default: today).",
    )
    parser.add_argument("--pypi-json-dir", type=Path)
    parser.add_argument(
        "--min-severity",
        default=os.environ.get("CVE_AUTOHEAL_MIN_SEVERITY", "critical,high"),
    )
    parser.add_argument(
        "--target",
        choices=("fixed", "latest"),
        default=os.environ.get("CVE_AUTOHEAL_TARGET", "fixed"),
    )
    parser.add_argument(
        "--surfaces", default=os.environ.get("CVE_AUTOHEAL_SURFACES", "python")
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="write the pins (default is to plan and report only)",
    )
    parser.add_argument(
        "--require-clean",
        dest="require_clean",
        action="store_true",
        default=os.environ.get("CVE_AUTOHEAL_REQUIRE_CLEAN", "1") != "0",
    )
    parser.add_argument(
        "--no-require-clean", dest="require_clean", action="store_false"
    )
    parser.add_argument(
        "--no-defer",
        dest="defer_stale",
        action="store_false",
        default=os.environ.get("CVE_AUTOHEAL_NO_DEFER", "0") == "0",
        help=(
            "never excuse a refusal for coming from a stale SBOM. This is what "
            "the post-build re-gate runs with: the SBOMs have just been "
            "regenerated, so a deferral there would have nothing left to defer "
            "TO. Deferral must never be the last word."
        ),
    )
    return parser


_REPORT_NAME_RE = re.compile(r"^cve-(\d+(?:\.\d+)*)([^/]*)\.json$")


def project_version(root: Path) -> str:
    env = os.environ.get("GADNET_VERSION", "").strip()
    if env:
        return env
    conf = root / "config" / "system.conf"
    try:
        text = conf.read_text(encoding="utf-8")
    except OSError:
        return ""
    match = re.search(
        r'^\s*export\s+GADNET_VERSION\s*=\s*"([^"]*)"', text, re.MULTILINE
    )
    return match.group(1).strip() if match else ""


def default_report_path(root: Path, artifacts: Path) -> Path | None:
    version = project_version(root)
    if version:
        exact = artifacts / f"cve-{version}.json"
        if exact.is_file():
            return exact
    versioned: list[tuple[tuple[int, ...], str, Path]] = []
    for path in artifacts.glob("cve-*.json"):
        match = _REPORT_NAME_RE.match(path.name)
        if match:
            versioned.append((version_key(match.group(1)), match.group(2), path))
    if not versioned:
        return None
    chosen = max(versioned)[2]
    if version:
        _warn(
            f"no artifacts/cve-{version}.json for GADNET_VERSION {version}; "
            f"judging the newest report on disk, {chosen.name}"
        )
    return chosen


_ALPINE_SBOM_NAME_RE = re.compile(r"^sbom-alpine-(\d+(?:\.\d+)*)([^/]*)\.json$")


def default_alpine_sbom_path(root: Path, artifacts: Path) -> Path | None:
    version = project_version(root)
    if version:
        exact = artifacts / f"sbom-alpine-{version}.json"
        if exact.is_file():
            return exact
    versioned: list[tuple[tuple[int, ...], str, Path]] = []
    for path in artifacts.glob("sbom-alpine-*.json"):
        match = _ALPINE_SBOM_NAME_RE.match(path.name)
        if match:
            versioned.append((version_key(match.group(1)), match.group(2), path))
    return max(versioned)[2] if versioned else None


VENDOR_TABLE_FILES = (
    Path("docs") / "security" / "vendor-exceptions.md",
    Path(".claude") / "rules" / "73-supply-chain-sbom.md",
    Path("CLAUDE.md"),
)


def vendor_table_path(root: Path) -> Path:
    for rel in VENDOR_TABLE_FILES:
        candidate = root / rel
        if not candidate.is_file():
            continue
        text = candidate.read_text(encoding="utf-8", errors="replace")
        if any(_VENDOR_HEADING_RE.match(line.strip()) for line in text.splitlines()):
            return candidate
    return root / VENDOR_TABLE_FILES[0]


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root: Path = args.project_root
    requirements = args.requirements or (root / "requirements.txt")
    claude_md = args.claude_md or vendor_table_path(root)
    build_lib = args.build_lib or (root / "image" / "build-lib")
    artifacts = root / "artifacts"
    state_path = args.state or (artifacts / "cve-autoheal-state.json")
    report_dir = args.report_dir or (root / "audit-reports")

    report_path = args.report
    if report_path is None:
        report_path = default_report_path(root, artifacts)
    if report_path is None or not report_path.is_file():
        _warn(
            "no artifacts/cve-*.json to read; the first build seeds it in Phase 11. "
            "Nothing to heal."
        )
        return EXIT_BOOTSTRAP

    try:
        min_severity = _severity_set(args.min_severity)
    except argparse.ArgumentTypeError as exc:
        _warn(str(exc))
        return EXIT_FAILED
    surfaces = {s.strip().lower() for s in args.surfaces.split(",") if s.strip()}

    try:
        report = current_image_report(load_report(report_path), artifacts)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        _warn(f"cannot use {report_path.name}: {exc}")
        return EXIT_FAILED

    waivers_path = args.waivers
    if waivers_path is None:
        default_waivers = root / "audit-reports" / "waivers" / "cve-waivers.json"
        if default_waivers.is_file():
            waivers_path = default_waivers
    waivers = load_waivers(waivers_path, today=args.today)
    if waivers_path is not None:
        matched = apply_waivers(report, waivers)
        warn_stale_waivers(waivers, matched)
        _log(f"{len(waivers)} active waiver(s) from {waivers_path.name}")

    try:
        original = requirements.read_text(encoding="utf-8")
    except OSError as exc:
        _warn(f"cannot read {requirements}: {exc}")
        return EXIT_FAILED

    requirements_name = requirements.name
    surfaces_disabled: list[Refusal] = []
    if args.require_clean and args.apply and "python" in surfaces:
        if _git_is_clean(root, requirements_name) is False:
            _warn(
                f"{requirements_name} already has uncommitted changes; refusing to "
                "blend a heal into them (CVE_AUTOHEAL_REQUIRE_CLEAN=0 overrides)"
            )
            surfaces.discard("python")
            surfaces_disabled.append(
                Refusal(
                    surface="python",
                    name=requirements_name,
                    reason="worktree-dirty",
                    detail=f"{requirements_name} has uncommitted changes",
                    action=(
                        "commit or stash them so the heal's own diff is "
                        "unambiguous, or set CVE_AUTOHEAL_REQUIRE_CLEAN=0"
                    ),
                )
            )

    protected, prefixes, readable = protected_apk_pins(claude_md, build_lib)
    if not readable:
        _warn(
            "the vendor-exception table in CLAUDE.md could not be parsed; the apk "
            "surface is refused wholesale"
        )
    state = load_state(state_path)

    alpine_sbom = args.alpine_sbom
    if alpine_sbom is None:
        alpine_sbom = default_alpine_sbom_path(root, artifacts)

    plan = plan_heals(
        report,
        requirements_text=original,
        min_severity=min_severity,
        surfaces=surfaces,
        protected=protected,
        protected_prefixes=prefixes,
        protected_readable=readable,
        attempts=state.get("attempts", {}),
        target_mode=args.target,
        pypi_json_dir=args.pypi_json_dir,
        alpine_sbom=alpine_sbom,
        requirements_name=requirements_name,
        apk_manifest_text=apk_pin_manifest_text(
            build_lib, root / "config" / "package-requirements.conf"
        ),
    )
    plan.refused = surfaces_disabled + plan.refused

    report_version = str(report.get("version", ""))
    deferred_count = 0
    stale: dict[str, str] = {}
    if args.defer_stale and report_version:
        stale = stale_surfaces(root, report_version)
        deferred_count = defer_stale_refusals(
            plan, deferrable_purls(root, report_version, stale)
        )
        if deferred_count:
            _log(
                f"{deferred_count} refusal(s) deferred: read from "
                f"{', '.join(sorted(stale))}, which this build regenerates"
            )

    mode = "apply" if args.apply else "report-only"
    resolvability = "not checked (nothing rewritten)"
    wrote_pins = False

    if plan.applied and args.apply:
        new_text = plan.requirements_text or original
        if not requirements_invariant_holds(new_text):
            _warn(
                "the rewritten file lost an exact pin; restoring the original and refusing"
            )
            return EXIT_FAILED
        resolved, detail = pip_resolves(new_text)
        resolvability = detail
        if not resolved:
            _warn(f"pip cannot resolve the bumped pins; refusing: {detail}")
            return EXIT_FAILED
        requirements.write_text(new_text, encoding="utf-8", newline="\n")
        wrote_pins = True
        for item in plan.applied:
            _log(f"bumped {item.name} {item.from_version} -> {item.to_version}")
    elif plan.applied:
        resolvability = "not checked (report-only)"

    run_stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    report_sha = hashlib.sha256(report_path.read_bytes()).hexdigest()
    finding_count = sum(
        len(v or []) for v in report.get("vulnerabilities", {}).values()
    )

    report_dir.mkdir(parents=True, exist_ok=True)
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    rendered = render_report(
        plan,
        report_name=report_path.name,
        report_sha=report_sha,
        finding_count=finding_count,
        component_count=len(report.get("vulnerabilities", {})),
        min_severity=min_severity,
        surfaces=surfaces,
        mode=mode,
        version=str(report.get("version", "?")),
        git_head=_git_head(root),
        resolvability=resolvability,
        requirements_name=requirements_name,
    )
    latest = report_dir / "supply-chain" / "cve-autoheal.md"
    latest.parent.mkdir(parents=True, exist_ok=True)
    latest.write_text(rendered, encoding="utf-8", newline="\n")
    write_history(
        report_dir / "history", f"cve-autoheal-{today}.md", rendered, "cve-autoheal-"
    )
    blocking = [item for item in plan.refused if item.reason != DEFERRED_REASON]
    refused_path = report_dir / "cve-autoheal-REFUSED.md"
    if blocking:
        refused_path.write_text(
            render_refused(blocking, report_name=report_path.name),
            encoding="utf-8",
            newline="\n",
        )
    elif refused_path.exists():
        refused_path.unlink()

    attempts = dict(state.get("attempts", {}))
    if wrote_pins:
        for item in plan.applied:
            key = f"{item.surface}/{normalize_dist_name(item.name)}"
            previous = attempts.get(key) or {}
            attempts[key] = {
                "last_to": item.to_version,
                "count": int(previous.get("count", 0)) + 1,
                "last_run": run_stamp,
            }
    save_state(
        state_path,
        {
            "schema": STATE_SCHEMA,
            "last_run": run_stamp,
            "input_report": report_path.name,
            "input_report_sha256": report_sha,
            "min_severity": ",".join(sorted(min_severity)),
            "surfaces": sorted(surfaces),
            "mode": mode,
            "git_head": _git_head(root),
            "resolvability": resolvability,
            "wrote_pins": wrote_pins,
            "applied": [item.as_dict(run_stamp) for item in plan.applied],
            "refused": [item.as_dict() for item in plan.refused],
            "attempts": attempts,
        },
    )

    _log(
        f"{len(plan.applied)} applied, {len(blocking)} refused, "
        f"{deferred_count} deferred, {len(plan.waived)} waived, "
        f"{plan.below_threshold} below threshold (mode={mode})"
    )
    planned_but_unwritten = bool(plan.applied) and not wrote_pins
    strict = [
        item
        for item in blocking
        if item.reason not in UNACTIONABLE_REASONS
        and not (args.defer_stale and item.reason in SETTLED_BY_REBUILD_REASONS)
    ]
    if planned_but_unwritten or strict:
        return EXIT_NOTHING
    settled_by_rebuild = args.defer_stale and any(
        item.reason in SETTLED_BY_REBUILD_REASONS for item in blocking
    )
    if deferred_count or settled_by_rebuild:
        return EXIT_DEFERRED
    if blocking:
        return EXIT_UNACTIONABLE
    return EXIT_CLEAN


if __name__ == "__main__":
    sys.exit(main())
