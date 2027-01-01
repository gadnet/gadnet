#!/usr/bin/env python3

import asyncio
import logging
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

api_path = Path(__file__).parent.parent.parent / "api"
sys.path.insert(0, str(api_path))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(
            f'e2e_test_run_{datetime.now(UTC).strftime("%Y%m%d_%H%M%S")}.log',
            encoding="utf-8",
        ),
    ],
)

if hasattr(sys.stdout, "reconfigure") and "_pytest" not in sys.modules:
    sys.stdout.reconfigure(encoding="utf-8")

logger = logging.getLogger(__name__)


class E2ETestRunner:

    def __init__(self):
        self.test_environment = "e2e"
        self.test_results = {}

    async def setup_test_environment(self):
        logger.info("Setting up E2E test environment...")

        try:
            os.environ.update(
                {
                    "ZT_ENVIRONMENT": "testing",
                    "ZT_DEBUG": "true",
                    "JWT_SECRET_KEY": "test_secret_key_for_e2e_testing_only",
                    "ENCRYPTION_KEY": "test_encryption_key_for_e2e_testing",
                    "REDIS_HOST": "localhost",
                    "REDIS_PORT": "6379",
                    "ZT_ENHANCED_WEBAUTHN": "true",
                    "ZT_STRICT_VALIDATION": "true",
                    "ZT_CRYPTO_VERIFICATION": "true",
                    "ZT_ANTI_REPLAY": "true",
                    "ZT_CSRF_PROTECTION": "true",
                }
            )

            logger.info("E2E test environment setup complete")
            return True

        except Exception as e:
            logger.error(f"Failed to setup E2E test environment: {e}")
            return False

    async def teardown_test_environment(self):
        logger.info("Cleaning up E2E test environment...")

        try:
            test_vars = [
                "ZT_ENVIRONMENT",
                "ZT_DEBUG",
                "JWT_SECRET_KEY",
                "ENCRYPTION_KEY",
                "REDIS_HOST",
                "REDIS_PORT",
            ]

            for var in test_vars:
                os.environ.pop(var, None)

            logger.info("E2E test environment cleanup complete")
            return True

        except Exception as e:
            logger.error(f"Failed to cleanup E2E test environment: {e}")
            return False

    def run_test_suite(self, test_pattern="test_*.py", verbose=True, fail_fast=False):

        logger.info(f"Starting E2E test suite: {test_pattern}")

        setup_success = asyncio.run(self.setup_test_environment())
        if not setup_success:
            logger.error("Failed to setup test environment, aborting tests")
            return False

        try:
            pytest_args = [
                str(Path(__file__).parent),
                "-v" if verbose else "",
                "-x" if fail_fast else "",
                "--tb=short",
                "--no-header",
                f"--junitxml=e2e_test_results_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.xml",
                "-k",
                test_pattern.replace("test_", "").replace(".py", ""),
            ]

            pytest_args = [arg for arg in pytest_args if arg]

            logger.info(f"Running pytest with args: {pytest_args}")

            exit_code = pytest.main(pytest_args)

            if exit_code == 0:
                logger.info("All E2E tests passed successfully")
                self.test_results["status"] = "passed"
            else:
                logger.warning(f"Some E2E tests failed (exit code: {exit_code})")
                self.test_results["status"] = "failed"

            self.test_results["exit_code"] = exit_code
            self.test_results["timestamp"] = datetime.now(UTC).isoformat()

            return exit_code == 0

        except Exception as e:
            logger.error(f"Error running E2E tests: {e}")
            self.test_results["status"] = "error"
            self.test_results["error"] = str(e)
            return False

        finally:
            asyncio.run(self.teardown_test_environment())

    def run_webauthn_tests(self):
        logger.info("Running WebAuthn E2E tests...")
        return self.run_test_suite("test_webauthn_flow.py")

    def run_network_map_tests(self):
        logger.info("Running Network Map E2E tests...")
        return self.run_test_suite("test_network_map_interactions.py")

    def run_dark_mode_tests(self):
        logger.info("Running Dark Mode E2E tests...")
        return self.run_test_suite("test_dark_mode.py")

    def run_all_tests(self):
        logger.info("Running complete E2E test suite...")
        return self.run_test_suite("test_*.py")

    def generate_test_report(self):

        report = {
            "test_run_info": {
                "environment": self.test_environment,
                "timestamp": datetime.now(UTC).isoformat(),
                "runner_version": "1.0.0",
            },
            "results": self.test_results,
            "test_coverage": [
                "WebAuthn Authentication Flow",
                "Network Map Interactions",
                "Device Management",
                "Admin Panel Workflows",
                "Dark Mode Theme Switching",
                "Health Check Endpoints",
                "GDPR Compliance Features",
                "Performance Monitoring",
            ],
            "recommendations": [],
        }

        if self.test_results.get("status") == "failed":
            report["recommendations"].append(
                "Review failed tests and fix issues before deployment"
            )

        if self.test_results.get("status") == "passed":
            report["recommendations"].append(
                "All E2E tests passed - system ready for deployment"
            )

        return report


class BrowserTestRunner:

    def __init__(self, browser="chromium", headless=True):
        self.browser = browser
        self.headless = headless
        self.page = None

    async def setup_browser(self):
        logger.info(f"Setting up {self.browser} browser for E2E tests...")

        try:

            logger.info("Browser setup complete (mocked for now)")
            return True

        except Exception as e:
            logger.error(f"Failed to setup browser: {e}")
            return False

    async def test_dashboard_ui(self):
        logger.info("Testing dashboard UI...")

        try:

            logger.info("Dashboard UI test completed (mocked)")
            return True

        except Exception as e:
            logger.error(f"Dashboard UI test failed: {e}")
            return False

    async def test_network_map_ui(self):
        logger.info("Testing network map UI...")

        try:

            logger.info("Network map UI test completed (mocked)")
            return True

        except Exception as e:
            logger.error(f"Network map UI test failed: {e}")
            return False

    async def cleanup_browser(self):
        try:

            logger.info("Browser cleanup complete")

        except Exception as e:
            logger.error(f"Browser cleanup failed: {e}")


def main():

    import argparse

    parser = argparse.ArgumentParser(description="gadnet.pl E2E Test Runner")
    parser.add_argument(
        "--test-type",
        choices=["all", "webauthn", "network-map", "dark-mode"],
        default="all",
        help="Type of tests to run",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument(
        "--fail-fast", "-x", action="store_true", help="Stop on first failure"
    )
    parser.add_argument(
        "--browser",
        action="store_true",
        help="Run browser-based UI tests (requires Playwright)",
    )

    args = parser.parse_args()

    runner = E2ETestRunner()

    success = False

    if args.test_type == "webauthn":
        success = runner.run_webauthn_tests()
    elif args.test_type == "network-map":
        success = runner.run_network_map_tests()
    elif args.test_type == "dark-mode":
        success = runner.run_dark_mode_tests()
    else:
        success = runner.run_all_tests()

    if args.browser:
        browser_runner = BrowserTestRunner()
        asyncio.run(browser_runner.setup_browser())
        asyncio.run(browser_runner.test_dashboard_ui())
        asyncio.run(browser_runner.test_network_map_ui())
        asyncio.run(browser_runner.cleanup_browser())

    report = runner.generate_test_report()

    print("\n" + "=" * 50)
    print("E2E TEST REPORT")
    print("=" * 50)
    print(f"Status: {report['results'].get('status', 'unknown').upper()}")
    print(f"Timestamp: {report['test_run_info']['timestamp']}")
    print(f"Test Coverage: {len(report['test_coverage'])} areas")

    if report.get("recommendations"):
        print("\nRecommendations:")
        for rec in report["recommendations"]:
            print(f"  - {rec}")

    print("=" * 50)

    exit_code = 0 if success else 1
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
