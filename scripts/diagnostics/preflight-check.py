#!/usr/bin/env python3

import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


class Colors:
    GREEN = "\033[0;32m"
    RED = "\033[0;31m"
    YELLOW = "\033[1;33m"
    BLUE = "\033[0;34m"
    PURPLE = "\033[0;35m"
    CYAN = "\033[0;36m"
    NC = "\033[0m"
    BOLD = "\033[1m"


class DiagnosticResult:

    def __init__(
        self,
        name: str,
        passed: bool,
        message: str,
        details: dict[str, Any] | None = None,
        recommendation: str | None = None,
    ) -> None:
        self.name = name
        self.passed = passed
        self.message = message
        self.details: dict[str, Any] = details or {}
        self.recommendation = recommendation

    def __repr__(self):
        status = (
            f"{Colors.GREEN}✅ PASS{Colors.NC}"
            if self.passed
            else f"{Colors.RED}❌ FAIL{Colors.NC}"
        )
        return f"[{status}] {self.name}: {self.message}"


class PreFlightChecker:

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.results: list[DiagnosticResult] = []
        self.critical_failures = 0
        self.warnings = 0

        self.project_root = Path(__file__).parent.parent.parent.absolute()
        self.env_file = self.project_root / ".env"

    def log(self, message: str, color: str = Colors.NC):
        print(f"{color}{message}{Colors.NC}")

    def log_section(self, title: str):
        print()
        print(f"{Colors.BOLD}{Colors.PURPLE}{'=' * 80}{Colors.NC}")
        print(f"{Colors.BOLD}{Colors.PURPLE}{title}{Colors.NC}")
        print(f"{Colors.BOLD}{Colors.PURPLE}{'=' * 80}{Colors.NC}")

    def run_check(self, name: str, check) -> None:
        try:
            result = check()
        except Exception as exc:  # noqa: BLE001
            result = DiagnosticResult(
                name,
                False,
                f"Check crashed: {type(exc).__name__}: {exc}",
                recommendation="This is a defect in the diagnostic check itself.",
            )
        self.add_result(result)

    def add_result(self, result: DiagnosticResult):
        self.results.append(result)
        if not result.passed:
            self.critical_failures += 1

        status_icon = "✅" if result.passed else "❌"
        status_color = Colors.GREEN if result.passed else Colors.RED
        print(f"{status_color}{status_icon} {result.name}{Colors.NC}")
        print(f"   {result.message}")

        if result.details and self.verbose:
            for key, value in result.details.items():
                print(f"   {Colors.CYAN}  {key}: {value}{Colors.NC}")

        if result.recommendation:
            print(
                f"   {Colors.YELLOW}💡 Recommendation: {result.recommendation}{Colors.NC}"
            )

    def check_python_version(self) -> DiagnosticResult:
        version = sys.version_info
        version_str = f"{version.major}.{version.minor}.{version.micro}"

        required_major = 3
        required_minor = 9

        passed = version.major >= required_major and version.minor >= required_minor

        if passed:
            message = f"Python {version_str} (required: 3.9+)"
            return DiagnosticResult("Python Version", True, message)
        message = f"Python {version_str} is too old (required: 3.9+)"
        recommendation = "Install Python 3.9 or newer"
        return DiagnosticResult(
            "Python Version", False, message, recommendation=recommendation
        )

    def check_venv(self) -> DiagnosticResult:
        in_venv = hasattr(sys, "real_prefix") or (
            hasattr(sys, "base_prefix") and sys.base_prefix != sys.prefix
        )
        venv_path = self.project_root / "venv"

        if in_venv:
            message = f"Virtual environment active: {sys.prefix}"
            return DiagnosticResult("Virtual Environment", True, message)
        if venv_path.exists():
            message = "Virtual environment exists but not activated"
            recommendation = f"Activate with: source {venv_path}/bin/activate"
            return DiagnosticResult(
                "Virtual Environment", False, message, recommendation=recommendation
            )
        message = "Virtual environment not found"
        recommendation = f"Create with: python3 -m venv {venv_path}"
        return DiagnosticResult(
            "Virtual Environment", False, message, recommendation=recommendation
        )

    def check_required_packages(self) -> DiagnosticResult:
        from importlib import metadata

        required_packages = [
            "fastapi",
            "uvicorn",
            "redis",
            "pydantic",
            "cryptography",
            "aiofiles",
            "psutil",
        ]

        missing_packages = []
        installed_versions = {}

        for package in required_packages:
            try:
                installed_versions[package] = metadata.version(package)
            except metadata.PackageNotFoundError:
                missing_packages.append(package)

        if not missing_packages:
            message = (
                f"All required packages installed ({len(required_packages)} packages)"
            )
            return DiagnosticResult(
                "Required Packages", True, message, details=installed_versions
            )
        message = (
            f"Missing {len(missing_packages)} packages: {', '.join(missing_packages)}"
        )
        recommendation = f"Install with: pip install {' '.join(missing_packages)}"
        return DiagnosticResult(
            "Required Packages", False, message, recommendation=recommendation
        )

    def load_env_file(self) -> dict[str, str]:
        env_vars = {}

        if not self.env_file.exists():
            return env_vars

        try:
            with open(self.env_file) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        key, value = line.split("=", 1)
                        env_vars[key.strip()] = value.strip()
        except Exception as e:
            self.log(f"Warning: Failed to parse .env file: {e}", Colors.YELLOW)

        return env_vars

    def check_env_file(self) -> DiagnosticResult:
        if not self.env_file.exists():
            message = f".env file not found at {self.env_file}"
            recommendation = "Copy .env.example to .env and configure"
            return DiagnosticResult(
                "Environment File", False, message, recommendation=recommendation
            )

        env_vars = self.load_env_file()

        required_vars = [
            "REDIS_PASSWORD",
            "JWT_SECRET_KEY",
            "ENCRYPTION_KEY",
            "ZT_FILE_ENCRYPTION_KEY",
            "API_SECRET_KEY",
        ]

        missing_vars = [var for var in required_vars if var not in env_vars]

        if missing_vars:
            message = f"Missing {len(missing_vars)} required variables: {', '.join(missing_vars)}"
            recommendation = "Run: python scripts/setup/generate-secure-env.py"
            return DiagnosticResult(
                "Environment File", False, message, recommendation=recommendation
            )
        message = f".env file valid with {len(env_vars)} variables"
        return DiagnosticResult("Environment File", True, message)

    def check_redis_config(self) -> DiagnosticResult:
        env_vars = self.load_env_file()

        redis_host = env_vars.get("REDIS_HOST", "localhost")
        redis_port_str = env_vars.get("REDIS_PORT", "6379")
        redis_db_str = env_vars.get("REDIS_DATABASE", "0")
        redis_password = env_vars.get("REDIS_PASSWORD", "")

        config_issues = []
        config_details = {}

        try:
            redis_port = int(redis_port_str)
            if redis_port < 1 or redis_port > 65535:
                config_issues.append(f"Invalid port: {redis_port} (must be 1-65535)")
            else:
                config_details["port"] = redis_port
        except ValueError:
            config_issues.append(f"Invalid port format: {redis_port_str}")
            redis_port = 6379

        try:
            redis_db = int(redis_db_str)
            if redis_db < 0 or redis_db > 15:
                config_issues.append(f"Invalid DB: {redis_db} (must be 0-15)")
            else:
                config_details["db"] = redis_db
        except ValueError:
            config_issues.append(f"Invalid DB format: {redis_db_str}")
            redis_db = 0

        if not redis_host:
            config_issues.append("Redis host not specified")
        else:
            config_details["host"] = redis_host

        if not redis_password or redis_password in [
            "change_me_in_production",
            "password",
            "redis",
        ]:
            config_issues.append("Weak or default Redis password")
            config_details["password"] = "[WEAK/DEFAULT]"
        else:
            config_details["password"] = "[REDACTED]"

        if config_issues:
            message = f"Redis config has {len(config_issues)} issues"
            recommendation = "Fix issues in .env file: " + "; ".join(config_issues)
            return DiagnosticResult(
                "Redis Config",
                False,
                message,
                details=config_details,
                recommendation=recommendation,
            )
        message = f"Redis config valid: {redis_host}:{redis_port}/DB{redis_db}"
        return DiagnosticResult("Redis Config", True, message, details=config_details)

    def check_redis_service(self) -> DiagnosticResult:
        try:
            result = subprocess.run(
                ["rc-service", "redis", "status"],
                capture_output=True,
                text=True,
                timeout=5,
            )

            if result.returncode == 0:
                message = "Redis service is running (rc-service)"
                return DiagnosticResult("Redis Service", True, message)
            message = "Redis service not running"
            recommendation = "Start with: rc-service redis start"
            return DiagnosticResult(
                "Redis Service", False, message, recommendation=recommendation
            )

        except FileNotFoundError:
            try:
                result = subprocess.run(
                    ["systemctl", "is-active", "redis-server"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )

                if result.returncode == 0 and result.stdout.strip() == "active":
                    message = "Redis service is running (systemd)"
                    return DiagnosticResult("Redis Service", True, message)
                message = "Redis service not running"
                recommendation = "Start with: systemctl start redis-server (or rc-service redis start on Alpine)"
                return DiagnosticResult(
                    "Redis Service", False, message, recommendation=recommendation
                )

            except FileNotFoundError:
                message = "Cannot check Redis service (rc-service not available on Alpine Linux)"
                recommendation = "Check manually: ps aux | grep redis"
                return DiagnosticResult(
                    "Redis Service", False, message, recommendation=recommendation
                )

        except Exception as e:
            message = f"Failed to check Redis service: {e}"
            return DiagnosticResult("Redis Service", False, message)

    def check_redis_port(self) -> DiagnosticResult:
        env_vars = self.load_env_file()
        redis_host = env_vars.get("REDIS_HOST", "localhost")
        redis_port = int(env_vars.get("REDIS_PORT", "6379"))

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((redis_host, redis_port))
            sock.close()

            if result == 0:
                message = f"Redis port {redis_port} is open on {redis_host}"
                return DiagnosticResult("Redis Port", True, message)
            message = f"Redis port {redis_port} is closed on {redis_host}"
            recommendation = f"Check if Redis is listening on {redis_host}:{redis_port}"
            return DiagnosticResult(
                "Redis Port", False, message, recommendation=recommendation
            )

        except socket.gaierror:
            message = f"Cannot resolve hostname: {redis_host}"
            recommendation = "Check REDIS_HOST in .env"
            return DiagnosticResult(
                "Redis Port", False, message, recommendation=recommendation
            )
        except Exception as e:
            message = f"Failed to check port: {e}"
            return DiagnosticResult("Redis Port", False, message)

    def check_redis_connection(self) -> DiagnosticResult:
        try:
            import redis
        except ImportError:
            message = "redis-py package not installed"
            recommendation = "Install with: pip install redis"
            return DiagnosticResult(
                "Redis Connection", False, message, recommendation=recommendation
            )

        env_vars = self.load_env_file()
        redis_host = env_vars.get("REDIS_HOST", "localhost")
        redis_port = int(env_vars.get("REDIS_PORT", "6379"))
        redis_db = int(env_vars.get("REDIS_DATABASE", "0"))
        redis_password = env_vars.get("REDIS_PASSWORD", "")

        connection_details = {}

        try:
            client = redis.Redis(
                host=redis_host,
                port=redis_port,
                db=redis_db,
                password=redis_password or None,
                socket_timeout=5,
                socket_connect_timeout=5,
                decode_responses=True,
            )

            start_time = time.time()
            ping_response = client.ping()
            ping_time = (time.time() - start_time) * 1000

            if not ping_response:
                message = "Redis PING failed"
                return DiagnosticResult("Redis Connection", False, message)

            connection_details["ping_time_ms"] = f"{ping_time:.2f}"

            test_key = f"preflight_test_{int(time.time())}"
            test_value = "test_value_12345"

            client.set(test_key, test_value, ex=10)

            retrieved_value = client.get(test_key)
            if retrieved_value != test_value:
                message = "Redis GET operation failed (value mismatch)"
                return DiagnosticResult("Redis Connection", False, message)

            client.delete(test_key)

            if client.get(test_key) is not None:
                message = "Redis DELETE operation failed"
                return DiagnosticResult("Redis Connection", False, message)

            connection_details["auth"] = "OK" if redis_password else "No password"
            connection_details["operations"] = "PING, SET, GET, DELETE - all OK"

            message = (
                f"Redis connection successful to {redis_host}:{redis_port}/DB{redis_db}"
            )
            return DiagnosticResult(
                "Redis Connection", True, message, details=connection_details
            )

        except redis.exceptions.AuthenticationError:
            message = "Redis authentication failed - wrong password"
            recommendation = "Check REDIS_PASSWORD in .env matches Redis server config"
            return DiagnosticResult(
                "Redis Connection", False, message, recommendation=recommendation
            )

        except redis.exceptions.ConnectionError as e:
            message = f"Cannot connect to Redis: {e}"
            recommendation = "Check if Redis is running and accessible"
            return DiagnosticResult(
                "Redis Connection", False, message, recommendation=recommendation
            )

        except redis.exceptions.TimeoutError:
            message = "Redis connection timeout"
            recommendation = "Check network connectivity and Redis performance"
            return DiagnosticResult(
                "Redis Connection", False, message, recommendation=recommendation
            )

        except Exception as e:
            message = f"Redis connection test failed: {e}"
            return DiagnosticResult("Redis Connection", False, message)

    def _is_first_boot(self) -> bool:
        marker = Path("/etc/gadnet/.first-boot-completed")
        if not marker.exists():
            return True
        try:
            age = time.time() - marker.stat().st_mtime
            return age < 120
        except Exception:
            return False

    def check_filesystem(self) -> DiagnosticResult:
        writable_dirs = [
            Path("/var/log/gadnet"),
            Path("/var/lib/gadnet"),
        ]
        source_api = self.project_root / "router/api"
        readable_dirs = [
            source_api if source_api.is_dir() else self.project_root / "api"
        ]

        if not self._is_first_boot():
            readable_dirs.append(Path("/etc/gadnet/certs"))

        issues = []

        for dir_path in writable_dirs:
            if not dir_path.exists():
                issues.append(f"Directory missing: {dir_path}")
            elif not os.access(dir_path, os.W_OK):
                issues.append(f"No write permission: {dir_path}")
        for dir_path in readable_dirs:
            if not dir_path.exists():
                issues.append(f"Directory missing: {dir_path}")
            elif not os.access(dir_path, os.R_OK | os.X_OK):
                issues.append(f"No read permission: {dir_path}")

        try:
            import shutil

            usage = shutil.disk_usage("/")
            free_gb = usage.free / (1024**3)

            if free_gb < 1:
                issues.append(f"Low disk space: {free_gb:.2f} GB free")
        except Exception:
            pass

        if issues:
            message = f"Filesystem has {len(issues)} issues"
            recommendation = "; ".join(issues[:3])
            return DiagnosticResult(
                "Filesystem", False, message, recommendation=recommendation
            )
        message = "Filesystem permissions and disk space OK"
        return DiagnosticResult("Filesystem", True, message)

    def check_network_interfaces(self) -> DiagnosticResult:
        try:
            import netifaces2 as netifaces

            interfaces = netifaces.interfaces()

            if not interfaces:
                message = "No network interfaces found"
                return DiagnosticResult("Network Interfaces", False, message)

            message = f"Found {len(interfaces)} network interfaces"
            details = {"interfaces": ", ".join(interfaces[:5])}
            return DiagnosticResult(
                "Network Interfaces", True, message, details=details
            )

        except ImportError:
            try:
                import psutil

                interfaces = list(psutil.net_if_addrs().keys())

                message = f"Found {len(interfaces)} network interfaces"
                details = {"interfaces": ", ".join(interfaces[:5])}
                return DiagnosticResult(
                    "Network Interfaces", True, message, details=details
                )
            except Exception as e:
                message = f"Cannot check network interfaces: {e}"
                return DiagnosticResult("Network Interfaces", False, message)

    def check_alpine_version(self) -> DiagnosticResult:
        try:
            with open("/etc/alpine-release") as f:
                version = f.read().strip()
                parts = version.split(".")
                major = int(parts[0])
                minor = int(parts[1]) if len(parts) > 1 else 0

                if major > 3 or (major == 3 and minor >= 19):
                    message = f"Alpine Linux {version} (compatible)"
                    return DiagnosticResult("Alpine Version", True, message)
                message = f"Alpine Linux {version} is too old (requires 3.19+)"
                recommendation = (
                    "Upgrade to Alpine Linux 3.19 or newer for optimal compatibility"
                )
                return DiagnosticResult(
                    "Alpine Version", False, message, recommendation=recommendation
                )

        except FileNotFoundError:
            message = "Not running on Alpine Linux"
            recommendation = "GADNET is optimized for Alpine Linux 3.19+. Other distributions may work but are not officially supported."
            return DiagnosticResult(
                "Alpine Version", False, message, recommendation=recommendation
            )
        except Exception as e:
            message = f"Cannot determine Alpine version: {e}"
            return DiagnosticResult("Alpine Version", False, message)

    def check_network_connectivity(self) -> DiagnosticResult:
        try:
            import socket

            try:
                socket.gethostbyname("google.com")
                dns_ok = True
            except socket.gaierror:
                dns_ok = False

            gateway_reachable = False
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex(("192.168.1.1", 80))
                sock.close()
                gateway_reachable = result == 0
            except Exception:
                pass

            has_network_ip = False
            try:
                hostname = socket.gethostname()
                ip = socket.gethostbyname(hostname)
                if not ip.startswith("127."):
                    has_network_ip = True
            except Exception:
                pass

            details = {
                "dns_resolution": "OK" if dns_ok else "FAILED",
                "gateway_reachable": "YES" if gateway_reachable else "NO",
                "has_network_ip": "YES" if has_network_ip else "NO",
            }

            if dns_ok or has_network_ip:
                message = "Network connectivity OK"
                return DiagnosticResult(
                    "Network Connectivity", True, message, details=details
                )
            message = "Limited or no network connectivity"
            recommendation = "Check network configuration and connectivity"
            return DiagnosticResult(
                "Network Connectivity",
                False,
                message,
                details=details,
                recommendation=recommendation,
            )

        except Exception as e:
            message = f"Cannot check network connectivity: {e}"
            return DiagnosticResult("Network Connectivity", False, message)

    def run_all_checks(self):
        self.log_section("🚀 GADNET PRE-FLIGHT DIAGNOSTIC CHECK")
        self.log(f"Project root: {self.project_root}", Colors.CYAN)
        self.log(f"Python: {sys.executable}", Colors.CYAN)
        print()

        self.log_section("🐍 PYTHON ENVIRONMENT")
        self.run_check("Python Version", self.check_python_version)
        self.run_check("Virtual Environment", self.check_venv)
        self.run_check("Required Packages", self.check_required_packages)

        self.log_section("⚙️  ENVIRONMENT CONFIGURATION")
        self.run_check("Environment File", self.check_env_file)

        self.log_section("🔴 REDIS DIAGNOSTICS")
        self.run_check("Redis Config", self.check_redis_config)
        self.run_check("Redis Service", self.check_redis_service)
        self.run_check("Redis Port", self.check_redis_port)
        self.run_check("Redis Connection", self.check_redis_connection)

        self.log_section("💾 SYSTEM RESOURCES")
        self.run_check("Filesystem", self.check_filesystem)
        self.run_check("Network Interfaces", self.check_network_interfaces)

        self.log_section("🌐 PLATFORM & CONNECTIVITY")
        self.run_check("Alpine Version", self.check_alpine_version)
        self.run_check("Network Connectivity", self.check_network_connectivity)

        self.print_summary()

    def print_summary(self):
        print()
        self.log_section("📊 DIAGNOSTIC SUMMARY")

        total_checks = len(self.results)
        passed_checks = sum(1 for r in self.results if r.passed)
        failed_checks = total_checks - passed_checks

        print(f"Total checks: {total_checks}")
        print(f"{Colors.GREEN}✅ Passed: {passed_checks}{Colors.NC}")
        if failed_checks > 0:
            print(f"{Colors.RED}❌ Failed: {failed_checks}{Colors.NC}")

        print()

        if failed_checks == 0:
            self.log(f"{Colors.GREEN}{'=' * 80}{Colors.NC}")
            self.log(f"{Colors.GREEN}PREFLIGHT CHECKS PASSED{Colors.NC}")
            self.log(f"{Colors.GREEN}{'=' * 80}{Colors.NC}")
            return 0
        self.log(f"{Colors.RED}{'=' * 80}{Colors.NC}")
        self.log(
            f"{Colors.RED}❌ {failed_checks} CHECK(S) FAILED - SYSTEM NOT READY{Colors.NC}"
        )
        self.log(f"{Colors.RED}{'=' * 80}{Colors.NC}")
        print()
        self.log("Failed checks:", Colors.YELLOW)
        for result in self.results:
            if not result.passed:
                print(f"  • {result.name}: {result.message}")
                if result.recommendation:
                    print(f"    → {result.recommendation}")

        return 1


def main():
    import argparse

    parser = argparse.ArgumentParser(description="GADNET Pre-Flight Diagnostic Check")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    args = parser.parse_args()

    checker = PreFlightChecker(verbose=args.verbose)
    checker.run_all_checks()

    return 1 if any(not r.passed for r in checker.results) else 0


if __name__ == "__main__":
    sys.exit(main())
