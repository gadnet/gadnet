#!/usr/bin/env python3

import importlib
import platform
import sys
from pathlib import Path


class Colors:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    RESET = "\033[0m"
    BOLD = "\033[1m"


def print_header(title):
    print(f"\n{Colors.BOLD}{Colors.BLUE}{'='*80}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BLUE}{title:^80}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BLUE}{'='*80}{Colors.RESET}\n")


def print_success(msg):
    print(f"{Colors.GREEN}[OK] {msg}{Colors.RESET}")


def print_error(msg):
    print(f"{Colors.RED}[ERROR] {msg}{Colors.RESET}")


def print_warning(msg):
    print(f"{Colors.YELLOW}[WARN] {msg}{Colors.RESET}")


def print_info(msg):
    print(f"{Colors.BLUE}[INFO] {msg}{Colors.RESET}")


test_results = {"passed": 0, "failed": 0, "warnings": 0, "errors": []}


def test_import(module_name, description="", platform_specific=False, optional=False):
    try:
        importlib.import_module(module_name)
        test_results["passed"] += 1
        desc_str = f" ({description})" if description else ""
        print_success(f"{module_name}{desc_str}")
        return True
    except ImportError as e:
        if optional or (platform_specific and platform.system() == "Windows"):
            test_results["warnings"] += 1
            print_warning(f"{module_name} - Optional/Platform-specific: {e}")
            return False
        test_results["failed"] += 1
        test_results["errors"].append(f"{module_name}: {e}")
        print_error(f"{module_name}: {e}")
        return False
    except Exception as e:
        test_results["failed"] += 1
        test_results["errors"].append(f"{module_name}: {e}")
        print_error(f"{module_name} - Unexpected error: {e}")
        return False


def main():
    print_header("GADNET Import Verification for Raspberry Pi 5")
    print_info(f"Python version: {sys.version}")
    print_info(f"Platform: {platform.system()} {platform.release()}")
    print_info(f"Machine: {platform.machine()}")

    print_header("Test 1: Standard Library Imports")

    standard_libs = [
        ("sys", "System-specific parameters"),
        ("os", "Operating system interfaces"),
        ("logging", "Logging facility"),
        ("datetime", "Date and time types"),
        ("pathlib", "Object-oriented filesystem paths"),
        ("asyncio", "Asynchronous I/O"),
        ("uvicorn", "ASGI server"),
        ("traceback", "Stack trace handling"),
        ("secrets", "Cryptographically secure random numbers"),
        ("base64", "Base64 encoding"),
        ("hashlib", "Secure hashes"),
        ("shutil", "High-level file operations"),
        ("subprocess", "Subprocess management"),
    ]

    for module, desc in standard_libs:
        test_import(module, desc)

    print_header("Test 2: Platform-Specific Unix Imports")

    unix_libs = [
        ("pwd", "Unix password database"),
        ("grp", "Unix group database"),
        ("fcntl", "File control and I/O control"),
    ]

    for module, desc in unix_libs:
        test_import(module, desc, platform_specific=True)

    print_header("Test 3: Core Framework Imports")

    framework_libs = [
        ("fastapi", "Modern web framework"),
        ("pydantic", "Data validation"),
        ("pydantic_settings", "Settings management"),
        ("uvicorn", "ASGI server"),
    ]

    for module, desc in framework_libs:
        test_import(module, desc)

    print_header("Test 4: Security & Authentication Imports")

    security_libs = [
        ("jwt", "PyJWT - JWT handling"),
        ("libpass", "Password hashing with Argon2"),
        ("argon2", "Argon2 password hasher"),
        ("cryptography", "Cryptographic recipes"),
        ("cbor2", "CBOR encoding for WebAuthn"),
        ("slowapi", "Rate limiting"),
    ]

    for module, desc in security_libs:
        test_import(module, desc)

    print_header("Test 5: Database & Caching Imports")

    database_libs = [
        ("redis", "Redis client"),
    ]

    for module, desc in database_libs:
        test_import(module, desc)

    print_header("Test 6: Network & HTTP Imports")

    network_libs = [
        ("requests", "HTTP library"),
        ("aiohttp", "Async HTTP client/server"),
        ("netifaces2", "Network interface information"),
    ]

    for module, desc in network_libs:
        test_import(module, desc)

    print_header("Test 7: Machine Learning Imports")

    ml_libs = [
        ("sklearn", "Scikit-learn ML library"),
        ("numpy", "Numerical computing"),
    ]

    for module, desc in ml_libs:
        test_import(module, desc)

    print_header("Test 8: Performance Imports")

    perf_libs = [
        ("uvloop", "Fast event loop", True, True),
        ("httptools", "Fast HTTP parsing", False, False),
    ]

    for item in perf_libs:
        if len(item) == 4:
            module, desc, platform_specific, optional = item
            test_import(module, desc, platform_specific, optional)
        else:
            module, desc = item
            test_import(module, desc)

    print_header("Test 9: GADNET Core Application Imports")

    project_root = Path(__file__).parent.parent
    if str(project_root) not in sys.path:
        sys.path.insert(0, str(project_root))

    app_modules = [
        ("api.core.startup_state", "Startup phase management"),
        ("api.core.env_initializer", "Environment initialization"),
        ("api.core.config", "Configuration management"),
        ("api.infrastructure.logging.logger_factory", "Logger factory"),
        ("api.core.certificate_manager", "Certificate management"),
        ("api.app_factory", "Application factory"),
        ("api.core.env_validator", "Environment validation"),
        ("api.core.secret_persistence", "Secret persistence"),
        ("api.core.first_boot", "First boot detection"),
        ("api.auth.dependencies", "Authentication dependencies"),
        ("api.infrastructure.middleware.replay_protection", "Replay protection"),
    ]

    for module, desc in app_modules:
        test_import(module, desc)

    print_header("Test 10: Platform Detection for Raspberry Pi 5")

    print_info(f"Platform: {platform.system()}")
    print_info(f"Machine: {platform.machine()}")
    print_info(f"Processor: {platform.processor()}")

    is_rpi = False
    rpi_model = "Unknown"

    if platform.system() == "Linux":
        try:
            with open("/proc/cpuinfo") as f:
                cpuinfo = f.read()
                if "Raspberry Pi" in cpuinfo:
                    is_rpi = True
                    if "Raspberry Pi 5" in cpuinfo:
                        rpi_model = "Raspberry Pi 5"
                        print_success(f"Detected: {rpi_model}")
                    else:
                        for line in cpuinfo.split("\n"):
                            if "Model" in line:
                                rpi_model = line.split(":")[-1].strip()
                                break
                        print_warning(
                            f"Detected Raspberry Pi but not Pi 5: {rpi_model}"
                        )
                else:
                    print_info("Not running on Raspberry Pi hardware")
        except FileNotFoundError:
            print_info("/proc/cpuinfo not found (not Linux or unusual system)")
    else:
        print_info(f"Running on {platform.system()} - Raspberry Pi detection skipped")

    print_header("Test Results Summary")

    total_tests = (
        test_results["passed"] + test_results["failed"] + test_results["warnings"]
    )

    print(f"\n{Colors.BOLD}Total tests run: {total_tests}{Colors.RESET}")
    print_success(f"Passed: {test_results['passed']}")

    if test_results["warnings"] > 0:
        print_warning(
            f"Warnings: {test_results['warnings']} (optional/platform-specific)"
        )

    if test_results["failed"] > 0:
        print_error(f"Failed: {test_results['failed']}")
        print(f"\n{Colors.RED}{Colors.BOLD}Errors found:{Colors.RESET}")
        for error in test_results["errors"]:
            print(f"  {Colors.RED}• {error}{Colors.RESET}")

        print(f"\n{Colors.YELLOW}{Colors.BOLD}Troubleshooting:{Colors.RESET}")
        print("  1. Install missing dependencies:")
        print(f"     {Colors.BLUE}pip install -r requirements.txt{Colors.RESET}")
        print("  2. Check Python version (requires 3.11+):")
        print(f"     {Colors.BLUE}python --version{Colors.RESET}")
        print("  3. On Raspberry Pi, use Alpine packages where available:")
        print(f"     {Colors.BLUE}apk add py3-numpy py3-scikit-learn{Colors.RESET}")

        return 1
    print(
        f"\n{Colors.GREEN}{Colors.BOLD}SUCCESS: All imports successful!{Colors.RESET}"
    )
    print(
        f"{Colors.GREEN}Application should start correctly on Raspberry Pi 5{Colors.RESET}"
    )

    if test_results["warnings"] > 0:
        print(
            f"\n{Colors.YELLOW}Note: {test_results['warnings']} optional/platform-specific warnings{Colors.RESET}"
        )
        print(f"{Colors.YELLOW}These are expected on non-Linux systems{Colors.RESET}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
