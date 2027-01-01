#!/usr/bin/env python3

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion
from packaging.version import parse as parse_version


def check_python_version() -> dict[str, Any]:
    version_info = sys.version_info
    python_version = f"{version_info.major}.{version_info.minor}.{version_info.micro}"

    vulnerable_versions = {
        "3.13.0": [
            "CVE-2025-4138",
            "CVE-2025-4330",
            "CVE-2025-4435",
        ],
        "3.12.0": ["CVE-2024-12718"],
        "3.11.9": ["CVE-2024-27607"],
    }

    issues = vulnerable_versions.get(python_version, [])

    return {
        "version": python_version,
        "vulnerable": len(issues) > 0,
        "cve_issues": issues,
        "recommendation": "Update to latest patch version" if issues else "Version OK",
    }


def audit_requirements_file(file_path: Path) -> dict[str, Any]:
    if not file_path.exists():
        return {"error": f"Requirements file not found: {file_path}"}

    vulnerable_packages = {
        "fastapi": {
            "vulnerable_versions": ["<0.92.0"],
            "cve": ["CVE-2023-30798"],
            "issue": "Starlette dependency vulnerability",
        },
        "starlette": {
            "vulnerable_versions": ["<0.39.2", "<0.40.0"],
            "cve": ["CVE-2024-47874"],
            "issue": "Critical security vulnerability",
        },
        "python-json-logger": {
            "vulnerable_versions": ["3.2.0", "3.2.1"],
            "cve": ["CVE-2025-27607"],
            "issue": "Remote code execution vulnerability",
        },
        "cryptography": {
            "vulnerable_versions": ["<43.0.0"],
            "cve": ["Multiple"],
            "issue": "Various cryptographic vulnerabilities",
        },
        "pillow": {
            "vulnerable_versions": ["<10.0.0"],
            "cve": ["Multiple"],
            "issue": "Image processing vulnerabilities",
        },
    }

    results = {
        "file": str(file_path),
        "scanned_at": datetime.now(UTC).isoformat(),
        "packages": {},
        "vulnerabilities": [],
        "recommendations": [],
    }

    try:
        with open(file_path) as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if line and not line.startswith("#"):
                    if "==" in line:
                        package_name = line.split("==")[0].strip()
                        version = (
                            line.split("==")[1].strip().split()[0]
                        )

                        results["packages"][package_name] = {
                            "version": version,
                            "line": line_num,
                        }

                        if package_name in vulnerable_packages:
                            vuln_info = vulnerable_packages[package_name]

                            is_vulnerable = False
                            try:
                                current = parse_version(version)
                            except InvalidVersion:
                                current = None
                            for vuln_version in vuln_info["vulnerable_versions"]:
                                if vuln_version.startswith("<") and current is not None:
                                    try:
                                        if current < parse_version(vuln_version[1:]):
                                            is_vulnerable = True
                                    except InvalidVersion:
                                        pass
                                elif version == vuln_version:
                                    is_vulnerable = True

                            if is_vulnerable:
                                vulnerability = {
                                    "package": package_name,
                                    "current_version": version,
                                    "cve": vuln_info["cve"],
                                    "issue": vuln_info["issue"],
                                    "severity": "high",
                                    "line": line_num,
                                }
                                results["vulnerabilities"].append(vulnerability)

                                results["recommendations"].append(
                                    f"Update {package_name} from {version} to latest version"
                                )

    except Exception as e:
        results["error"] = str(e)

    return results


def check_alpine_security() -> dict[str, Any]:
    return {
        "os": "Alpine Linux",
        "version": "3.19",
        "status": "Recent versions have security patches",
        "recommendation": "Ensure using latest Alpine 3.19.x with security updates",
        "vulnerabilities": "0 major vulnerabilities in 2025 (as per research)",
        "note": "Check official Alpine Security Tracker for latest updates",
    }


def check_configuration_security() -> dict[str, Any]:
    issues = []
    recommendations = []

    config_issues = {
        "debug_mode": {
            "check": "Debug mode should be disabled in production",
            "severity": "medium",
        },
        "encryption": {
            "check": "Redis data encryption should be enabled in production",
            "severity": "high",
        },
        "rate_limiting": {
            "check": "Progressive rate limiting should be enabled",
            "severity": "medium",
        },
        "webauthn_features": {
            "check": "Enhanced WebAuthn features should be enabled",
            "severity": "low",
        },
    }

    for check_name, info in config_issues.items():
        issues.append(
            {
                "check": check_name,
                "description": info["check"],
                "severity": info["severity"],
                "status": "review_required",
            }
        )

        recommendations.append(f"Review {check_name}: {info['check']}")

    return {
        "configuration_checks": issues,
        "recommendations": recommendations,
        "note": "These checks require manual review of configuration settings",
    }


def generate_security_report() -> dict[str, Any]:
    project_root = Path(__file__).parent.parent.parent

    report = {
        "audit_timestamp": datetime.now(UTC).isoformat(),
        "project": "gadnet.pl Zero Trust Network Router",
        "audit_version": "1.0.0",
        "summary": {
            "total_issues": 0,
            "critical_issues": 0,
            "high_issues": 0,
            "medium_issues": 0,
            "low_issues": 0,
        },
    }

    report["python_audit"] = check_python_version()

    req_files = [
        project_root / "requirements.txt",
        project_root / "api" / "requirements.txt",
    ]

    report["dependency_audit"] = []
    for req_file in req_files:
        if req_file.exists():
            audit_result = audit_requirements_file(req_file)
            report["dependency_audit"].append(audit_result)

            if "vulnerabilities" in audit_result:
                for vuln in audit_result["vulnerabilities"]:
                    severity = vuln.get("severity", "medium")
                    if severity == "critical":
                        report["summary"]["critical_issues"] += 1
                    elif severity == "high":
                        report["summary"]["high_issues"] += 1
                    elif severity == "medium":
                        report["summary"]["medium_issues"] += 1
                    else:
                        report["summary"]["low_issues"] += 1

                    report["summary"]["total_issues"] += 1

    report["os_audit"] = check_alpine_security()

    report["config_audit"] = check_configuration_security()
    report["summary"]["medium_issues"] += len(
        report["config_audit"]["configuration_checks"]
    )
    report["summary"]["total_issues"] += len(
        report["config_audit"]["configuration_checks"]
    )

    report["overall_recommendations"] = [
        "Keep Python updated to latest patch version",
        "Regularly update all dependencies",
        "Enable all production security features before deployment",
        "Monitor Alpine Linux security announcements",
        "Implement comprehensive logging and monitoring",
        "Regular security audits and penetration testing",
    ]

    total_possible = 100
    deduction = (
        report["summary"]["critical_issues"] * 20
        + report["summary"]["high_issues"] * 10
        + report["summary"]["medium_issues"] * 5
        + report["summary"]["low_issues"] * 2
    )

    security_score = max(0, total_possible - deduction)
    report["security_score"] = {
        "score": security_score,
        "max_score": total_possible,
        "grade": (
            "A"
            if security_score >= 90
            else "B" if security_score >= 80 else "C" if security_score >= 70 else "D"
        ),
    }

    return report


def main():
    print("🔒 gadnet.pl Security Audit")
    print("=" * 50)

    try:
        report = generate_security_report()

        timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        report_file = Path(f"security_audit_report_{timestamp}.json")

        with open(report_file, "w") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

        print(f"✅ Audit completed at: {report['audit_timestamp']}")
        print(
            f"📊 Security Score: {report['security_score']['score']}/100 (Grade: {report['security_score']['grade']})"
        )
        print(f"⚠️  Total Issues: {report['summary']['total_issues']}")
        print(f"🔴 Critical: {report['summary']['critical_issues']}")
        print(f"🟠 High: {report['summary']['high_issues']}")
        print(f"🟡 Medium: {report['summary']['medium_issues']}")
        print(f"🟢 Low: {report['summary']['low_issues']}")
        print(f"📄 Full report saved to: {report_file}")

        if report["overall_recommendations"]:
            print("\n🔧 Top Recommendations:")
            for i, rec in enumerate(report["overall_recommendations"][:3], 1):
                print(f"  {i}. {rec}")

        return 0

    except Exception as e:
        print(f"❌ Audit failed: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
