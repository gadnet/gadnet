#!/usr/bin/env python3

import logging
import os

import platform as _platform
import sys
from datetime import datetime
from pathlib import Path

from api.infrastructure.logging.logger_factory import get_module_logger
from api.project_paths import PROJECT_ROOT

_audit_silent_logger = get_module_logger(__name__)
if _platform.system() == "Windows":
    _log_dir = os.path.join(
        os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
        "gadnet",
        "logs",
    )
    os.makedirs(_log_dir, exist_ok=True)
    EMERGENCY_LOG = os.path.join(_log_dir, "startup.log")
else:
    EMERGENCY_LOG = "/var/log/gadnet/startup.log"
MAX_EMERGENCY_LOG_SIZE = 10 * 1024 * 1024


def emergency_log(msg):
    try:
        if (
            os.path.exists(EMERGENCY_LOG)
            and os.path.getsize(EMERGENCY_LOG) > MAX_EMERGENCY_LOG_SIZE
        ):
            backup_log = f"{EMERGENCY_LOG}.old"
            if os.path.exists(backup_log):
                os.remove(backup_log)
            os.rename(EMERGENCY_LOG, backup_log)

        with open(EMERGENCY_LOG, "a", encoding="utf-8") as f:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            pid = os.getpid()
            f.write(f"[{timestamp}] [PID:{pid}] {msg}\n")
        print(f"[EMERGENCY LOG] [PID:{os.getpid()}] {msg}")
    except Exception as e:
        print(f"[EMERGENCY LOG FAILED] {msg}: {e}", file=sys.stderr)


def fatal_startup_error(
    error_msg: str, exception: Exception | None = None, troubleshooting: list = None
):
    emergency_log(f"[CRITICAL] {error_msg}")
    if exception:
        import traceback

        stack_trace = traceback.format_exc()
        emergency_log(f"Exception: {exception}")
        emergency_log(f"Stack trace:\n{stack_trace}")

    print("=" * 80, file=sys.stderr)
    print("GADNET STARTUP FAILED", file=sys.stderr)
    print("=" * 80, file=sys.stderr)
    print(f"Error: {error_msg}", file=sys.stderr)

    if exception:
        print(f"Exception: {type(exception).__name__}: {exception}", file=sys.stderr)

    print("\nCheck logs for details:", file=sys.stderr)
    print(f"  - Startup log: {EMERGENCY_LOG}", file=sys.stderr)
    print("  - Application log: /var/log/gadnet/stdout.log", file=sys.stderr)
    print("  - System log: journalctl -u gadnet -n 50", file=sys.stderr)

    if troubleshooting:
        print("\nTroubleshooting steps:", file=sys.stderr)
        for step in troubleshooting:
            print(f"  - {step}", file=sys.stderr)
    else:
        print("\nCommon fixes:", file=sys.stderr)
        print(
            "  - Missing .env: sudo cp /etc/gadnet/config.env.example /etc/gadnet/config.env",
            file=sys.stderr,
        )
        print("  - Redis not running: sudo rc-service redis start", file=sys.stderr)
        print(
            "  - Permission issues: sudo chown -R gadnet:gadnet /etc/gadnet /var/lib/gadnet",
            file=sys.stderr,
        )
        print(
            "  - Generate secrets: python scripts/setup/generate-secure-env.py",
            file=sys.stderr,
        )

    try:
        with open(EMERGENCY_LOG, encoding="utf-8") as f:
            lines = f.readlines()
            if lines:
                recent_lines = lines[-20:]
                print("\n📜 Recent startup log entries:", file=sys.stderr)
                print("-" * 40, file=sys.stderr)
                for line in recent_lines:
                    print(line.rstrip(), file=sys.stderr)
                print("-" * 40, file=sys.stderr)
    except OSError as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )

    print("=" * 80, file=sys.stderr)
    sys.exit(1)


if not getattr(sys, "_gadnet_startup_logged", False):
    sys._gadnet_startup_logged = True
    try:
        with open(EMERGENCY_LOG, "a", encoding="utf-8") as f:
            f.write("=" * 80 + "\n")
            f.write(
                f"GADNET STARTUP - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - PID: {os.getpid()}\n"
            )
            f.write(
                f"Python: {sys.version.split()[0]} | CWD: {os.getcwd()} | Process: {os.getpid()}\n"
            )
            f.write(
                f"Parent PID: {os.getppid() if hasattr(os, 'getppid') else 'N/A'}\n"
            )
            f.write("=" * 80 + "\n")
    except Exception as e:
        print(
            f"WARNING: Could not write to emergency log {EMERGENCY_LOG}: {e}",
            file=sys.stderr,
        )
        print("Continuing startup... Check system logs for details.", file=sys.stderr)

    emergency_log("⚙️  Step 1/10: Initializing Python environment...")

import asyncio
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import uvicorn

if TYPE_CHECKING:
    from ssl import SSLContext

emergency_log("Step 1/10: Python environment initialized")

emergency_log("⚙️  Step 2/10: Setting up Python path...")
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
emergency_log(f"  Added to path: {os.path.dirname(os.path.abspath(__file__))}")
emergency_log("Step 2/10: Python path configured")

emergency_log("⚙️  Step 3/10: Initializing secure environment...")
try:
    from api.core.startup_state import StartupPhase, get_phase, set_phase

    set_phase(StartupPhase.ENV_LOADING)
    emergency_log("  Startup phase: ENV_LOADING")
    emergency_log("=== PHASE: ENV_LOADING - Loading environment ===")

    from api.infrastructure.configuration.env_initializer import (
        initialize_secure_environment,
    )

    if not initialize_secure_environment():
        fatal_startup_error(
            "Failed to initialize secure environment - application cannot start without secure secrets",
            troubleshooting=[
                "Check if .env file exists: ls -la /etc/gadnet/config.env",
                "Create from example: sudo cp /etc/gadnet/config.env.example /etc/gadnet/config.env",
                "Generate new secrets: python scripts/setup/generate-secure-env.py",
                "Check permissions: sudo chown gadnet:gadnet /etc/gadnet/config.env",
            ],
        )

    set_phase(StartupPhase.ENV_LOADED)
    emergency_log("  Startup phase: ENV_LOADED")
    emergency_log("=== PHASE: ENV_LOADED - Environment ready ===")
    emergency_log("Step 3/10: Secure environment initialized")

    early_logger = logging.getLogger("gadnet.startup")
    early_logger.info(
        f"📝 Logger initialized after environment loaded - PID: {os.getpid()}"
    )
    early_logger.info("  All secrets are now available for secure operation")

    from pathlib import Path

    from api.core.config import FIRST_BOOT_MARKER

    first_boot_marker = Path(FIRST_BOOT_MARKER)
    if first_boot_marker.exists():
        required_secrets = {
            "REDIS_PASSWORD": "Redis authentication",
            "ENCRYPTION_KEY": "Data encryption",
            "JWT_SECRET_KEY": "JWT token signing",
            "ZT_BACKUP_ENCRYPTION_KEY": "Backup encryption",
            "ZT_FILE_ENCRYPTION_KEY": "File encryption",
            "ZT_FILE_STORAGE_SALT": "File storage salt",
            "API_SECRET_KEY": "API authentication",
        }
        missing_secrets = []
        for secret_name, description in required_secrets.items():
            if not os.getenv(secret_name):
                missing_secrets.append(f"{secret_name} ({description})")

        if missing_secrets:
            early_logger.critical(
                "CRITICAL: Required secrets missing after first-boot completed!"
            )
            early_logger.critical(f"  Missing secrets: {', '.join(missing_secrets)}")
            early_logger.critical("  This indicates:")
            early_logger.critical("  - config.env file corruption")
            early_logger.critical("  - permission issues preventing env file read")
            early_logger.critical("  - accidental secret regeneration bug")
            fatal_startup_error(
                f"Required secrets missing: {', '.join(missing_secrets)}",
                troubleshooting=[
                    "Verify config file exists: ls -la /etc/gadnet/config.env",
                    "Check secrets in config: grep -E '(REDIS_PASSWORD|ENCRYPTION_KEY)' /etc/gadnet/config.env",
                    "Verify symlink: ls -la /opt/gadnet/.env",
                    "Check file permissions: stat /etc/gadnet/config.env",
                    "If corrupted, re-run first-boot stage 1: /opt/gadnet/scripts/deployment/first-boot/first-boot-stage1.sh",
                ],
            )
        else:
            early_logger.info("  All required secrets validated")
    else:
        early_logger.debug("  First-boot marker not found - assuming first boot")
except Exception as e:
    fatal_startup_error(
        f"Environment initialization failed: {e}",
        exception=e,
        troubleshooting=[
            "Check .env file exists and is readable",
            "Verify environment variables are set",
            "Check file permissions: ls -la /etc/gadnet/",
            "Review the stack trace above for specific errors",
        ],
    )

early_logger.debug("⚙️  Step 3.5/10: Importing core dependencies...")
try:
    set_phase(StartupPhase.CONFIG_INITIALIZING)
    early_logger.debug("  Startup phase: CONFIG_INITIALIZING")
    early_logger.info("=== PHASE: CONFIG_INITIALIZING - Loading configuration ===")

    current_phase = get_phase()
    if current_phase.value < StartupPhase.ENV_LOADED.value:
        early_logger.critical(
            "CRITICAL: Cannot initialize config - environment not loaded!"
        )
        early_logger.critical(f"  Current phase: {current_phase.name}")
        early_logger.critical("  Expected: ENV_LOADED or higher")
        early_logger.critical("  This indicates .env file was not loaded successfully")
        fatal_startup_error(
            "Environment not loaded before config initialization",
            troubleshooting=[
                "Check that .env file exists and is readable",
                "Verify initialize_secure_environment() completed successfully",
                "Check /tmp/gadnet-startup.log for detailed phase transitions",
            ],
        )

    early_logger.debug(
        f"  Importing api.core.config (current phase: {current_phase.name})..."
    )

    import sys

    modules_before = set(sys.modules.keys())

    try:
        import api.core.config as config_module

        early_logger.debug(f"  Config module imported: {type(config_module)}")

        modules_after = set(sys.modules.keys())
        new_modules = modules_after - modules_before
        if new_modules:
            api_modules = [m for m in new_modules if m.startswith("api.")]
            if api_modules:
                early_logger.debug(
                    f"  New modules loaded: {', '.join(sorted(api_modules)[:10])}"
                )
    except Exception as import_error:
        early_logger.critical(
            f"  Import FAILED: {type(import_error).__name__}: {import_error}"
        )
        early_logger.critical(
            f"  Modules imported before failure: {len(modules_before)}"
        )
        modules_after = set(sys.modules.keys())
        partial_imports = [
            m for m in (modules_after - modules_before) if m.startswith("api.")
        ]
        if partial_imports:
            early_logger.critical(
                f"  Partially imported: {', '.join(sorted(partial_imports))}"
            )
        raise

    early_logger.debug("  Calling config_module.get_config()...")
    global config
    config = config_module.get_config()
    early_logger.debug(f"  Config instance created: {type(config)}")
    config_module.config = config

    set_phase(StartupPhase.CONFIG_READY)
    early_logger.debug("  Startup phase: CONFIG_READY")
    early_logger.info("=== PHASE: CONFIG_READY - Configuration loaded ===")
    early_logger.debug("  Config module loaded and initialized")

    from api.core.config import SYSTEM_CONFIG

    if SYSTEM_CONFIG:
        early_logger.info(f"  system.conf loaded: {len(SYSTEM_CONFIG)} settings")
    else:
        early_logger.warning("  system.conf not loaded - using defaults")
        early_logger.warning(
            "  Searched paths: /etc/gadnet/system.conf, /opt/gadnet/config/system.conf, ./config/system.conf"
        )

    from api.infrastructure.logging.logger_factory import get_logger

    early_logger.debug("  Logger factory loaded")

    from api.certificates import certificate_manager

    early_logger.debug("  Certificate manager loaded")

    from api.app_factory import create_app

    early_logger.debug("  App factory loaded")

    early_logger.debug("Step 3.5/10: Core dependencies imported successfully")
except Exception as e:
    early_logger.critical("CRITICAL ERROR: Failed to import/initialize core modules")
    early_logger.critical(f"  Exception type: {type(e).__name__}")
    early_logger.critical(f"  Exception message: {e}")

    if "config_module" in locals():
        early_logger.critical(
            f"  config_module exists: type={type(config_module)}, value={config_module}"
        )
        if config_module is None:
            early_logger.critical("  config_module is None - this should NEVER happen!")
            early_logger.critical(
                "  This indicates an exception during module initialization"
            )
    else:
        early_logger.critical(
            "  config_module was never created - import failed completely"
        )

    try:
        current = get_phase()
        early_logger.critical(f"  Current startup phase: {current.name}")
    except Exception as phase_error:
        early_logger.critical(f"  Cannot get startup phase: {phase_error}")

    early_logger.critical("  Full traceback:")
    import traceback

    traceback.print_exc()

    if isinstance(e, ImportError):
        early_logger.critical("  This is an ImportError - missing package or module")
        early_logger.critical("  Possible causes:")
        early_logger.critical("  1. Missing package: pip install -r requirements.txt")
        early_logger.critical(
            "  2. Circular import: Check partially imported modules above"
        )
        if "partially initialized module" in str(e).lower():
            early_logger.critical("  CIRCULAR IMPORT DETECTED!")
            early_logger.critical(
                "  A module is trying to import something from a partially loaded module"
            )
    elif isinstance(e, RuntimeError) and "not ready" in str(e).lower():
        early_logger.critical(
            "  This is a RuntimeError about environment not being ready"
        )
        early_logger.critical(
            "  This indicates a race condition or initialization order problem"
        )
        early_logger.critical("  Common on Raspberry Pi due to slower I/O")
    elif isinstance(e, (AttributeError, NameError)):
        early_logger.critical(
            f"  This is a {type(e).__name__} - likely circular import issue!"
        )
        early_logger.critical(
            "  An exception occurred during config module initialization"
        )
        early_logger.critical("  Common cause: Module-level imports of 'config' object")
        early_logger.critical("  Check logs above for partially imported modules")
        if "NoneType" in str(e):
            early_logger.critical(
                "  The NoneType error means a variable wasn't initialized"
            )
            early_logger.critical(
                "  This happens when a module's initialization is interrupted"
            )
    else:
        early_logger.critical(f"  Unexpected exception type: {type(e).__name__}")

    sys.exit(1)

early_logger.debug("⚙️  Step 4/10: Initializing database...")
try:
    from api.core import database

    database.set_db(database.get_db())

    if not database.is_db_initialized():
        early_logger.critical("Database initialization returned None!")
        early_logger.critical(
            "  This means Redis is not available and file backend also failed."
        )
        early_logger.critical(
            "  The application cannot operate without a storage backend."
        )
        fatal_startup_error(
            "Database initialization failed - no storage backend available",
            troubleshooting=[
                "Check if Redis is running: rc-service redis status",
                "Start Redis: rc-service redis start",
                "Check Redis logs: cat /var/log/redis/redis.log",
                "Verify file backend directory exists: ls -la /var/lib/gadnet/",
            ],
        )

    early_logger.debug("  Database instance created and verified")
    early_logger.debug("Step 4/10: Database initialized")
except Exception as e:
    early_logger.warning(f"Database initialization deferred: {e}")
    early_logger.warning("  Database will be initialized on first use")

early_logger.debug("⚙️  Step 5/10: Initializing application logger...")
logger = get_logger(__name__)
logger.debug("Step 5/10: Application logger initialized")

logger.debug("Secure environment initialized with OWASP 2024 compliant secrets")

logger.debug("⚙️  Step 6/10: Creating FastAPI application...")
try:
    app = create_app()
    logger.debug("Step 6/10: FastAPI application created successfully")
except Exception as e:
    logger.critical(f"CRITICAL: Failed to create FastAPI application: {e}")
    import traceback

    traceback.print_exc()
    sys.exit(1)


from api.certificates.ca_bundle import ensure_ca_bundle_sync  # noqa: E402


async def _persist_certs_to_lbu():
    if _platform.system() == "Windows":
        return

    try:
        from .infrastructure.system.lbu_debounce import request_startup_lbu_commit

        if request_startup_lbu_commit("server certificate generated at startup"):
            logger.info("SSL certificate persistence scheduled (lbu commit)")
    except Exception as e:
        logger.warning(f"Could not schedule certificate persistence: {e}")


async def _prepare_boot_certificates(step_timeout: float) -> bool:
    logger.info("⚙️  Step 1/3: Checking SSL certificates...")
    certs_preexisting = os.path.exists(
        certificate_manager.cert_path
    ) and os.path.exists(certificate_manager.key_path)
    try:
        cert_available = await asyncio.wait_for(
            certificate_manager.handle_certificate_fallback(),
            timeout=step_timeout,
        )
        if cert_available:
            logger.info("Step 1/3: SSL certificates available")
            if not os.path.exists(certificate_manager.cert_path):
                logger.critical(
                    f"STARTUP FAILED: SSL certificate not found after generation: {certificate_manager.cert_path}"
                )
                logger.critical(
                    "CRITICAL ERROR: Certificate generation reported success but file missing"
                )
                sys.exit(1)
            if not os.path.exists(certificate_manager.key_path):
                logger.critical(
                    f"STARTUP FAILED: SSL key not found after generation: {certificate_manager.key_path}"
                )
                logger.critical(
                    "CRITICAL ERROR: Key generation reported success but file missing"
                )
                sys.exit(1)
            logger.debug("SSL certificates verified on disk")
            household_state = "failed"
            try:
                from api.certificates.household_cert import (
                    ensure_household_server_certificate,
                )

                household_state = await asyncio.wait_for(
                    ensure_household_server_certificate(),
                    timeout=step_timeout,
                )
            except Exception as household_error:
                logger.error(f"Household server certificate: {household_error}")
            if not certs_preexisting or household_state == "issued":
                await _persist_certs_to_lbu()
        elif not config.debug_mode:
            logger.critical("STARTUP FAILED: Could not generate SSL certificates")
            logger.critical("CRITICAL ERROR: SSL certificate issues in production")
            sys.exit(1)
        else:
            logger.warning(
                "Step 1/3: SSL certificates unavailable (debug mode - continuing)"
            )
    except TimeoutError:
        logger.critical(
            f"STARTUP FAILED: Certificate handling timed out after {step_timeout}s"
        )
        if not config.debug_mode:
            sys.exit(1)
        cert_available = False
    except Exception as cert_error:
        logger.error(f"Step 1/3 failed: Certificate handling error: {cert_error}")
        if not config.debug_mode:
            logger.critical("STARTUP FAILED: SSL certificate handling failed")
            logger.critical("CRITICAL ERROR: SSL certificate issues in production")
            sys.exit(1)
        cert_available = False
    return cert_available


async def _check_boot_storage(step_timeout: float) -> dict[str, Any]:
    logger.info("⚙️  Step 2/3: Waiting for critical services...")
    try:
        from api.startup import wait_for_critical_services

        services_ready = await wait_for_critical_services(max_wait_seconds=step_timeout)
        if services_ready["success"]:
            logger.info("Step 2/3: Critical services ready")
        else:
            logger.warning(
                f"Step 2/3: Services in degraded state - {len(services_ready.get('errors', []))} errors"
            )
    except Exception as services_error:
        error = str(services_error) or type(services_error).__name__
        logger.error("Step 2/3 failed: Services check error: %s", error)
        services_ready = {
            "success": False,
            "redis": {"status": "error", "available": False},
            "file_backend": {"status": "error", "available": False},
            "errors": [error],
        }
    return services_ready


async def _start_boot_setup_ap(step_timeout: float) -> tuple[bool, bool]:
    logger.info("⚙️  Step 3/3: Checking if Setup AP needed...")
    try:
        from api.startup import check_and_start_setup_ap

        setup_ap_started, admin_configured = await asyncio.wait_for(
            check_and_start_setup_ap(skip_pin_rotation=True),
            timeout=step_timeout,
        )
        if setup_ap_started:
            logger.info("Step 3/3: Setup AP started for initial configuration")
            logger.info("  (PIN rotation will start in uvicorn event loop)")
        else:
            logger.info("Step 3/3: Setup AP did not start")
    except TimeoutError:
        logger.error(f"Step 3/3 failed: Setup AP check timed out after {step_timeout}s")
        setup_ap_started = False
        admin_configured = False
    except Exception as setup_error:
        logger.error(f"Step 3/3 failed: Setup AP error: {setup_error}")
        setup_ap_started = False
        admin_configured = False
    return (setup_ap_started, admin_configured)


async def _resolve_boot_mtls(step_timeout: float) -> None:
    try:
        from api.certificates import mtls_mode
        from api.core.database import db as _db

        mtls_mode.set_decision(
            await asyncio.wait_for(
                mtls_mode.resolve_mtls_mode(_db, config.debug_mode),
                timeout=step_timeout,
            )
        )
    except Exception as mtls_error:
        logger.error(f"Step 4/3 failed: mTLS mode resolution error: {mtls_error}")
        from api.certificates import mtls_mode

        mtls_mode.set_decision(mtls_mode.MtlsDecision(False, "auto:error"))


async def _record_boot_admin_state(step_timeout: float) -> None:
    try:
        from api.core import admin_state

        admin_state.record_admin_at_process_start(
            await asyncio.wait_for(admin_state.probe_admin_flag(), timeout=step_timeout)
        )
    except Exception as stage_error:
        logger.warning(f"Step 5/3: admin-at-start not recorded: {stage_error}")


async def async_startup() -> tuple[bool, dict[str, Any], bool, bool]:
    logger.info("⚙️  Starting unified async initialization...")
    step_timeout = 60
    cert_available = await _prepare_boot_certificates(step_timeout)
    services_ready = await _check_boot_storage(step_timeout)
    if services_ready["success"]:
        setup_ap_started, admin_configured = await _start_boot_setup_ap(step_timeout)
    else:
        logger.warning("Step 3/3: Setup AP deferred until storage is ready")
        setup_ap_started, admin_configured = False, False
    await _resolve_boot_mtls(step_timeout)
    await _record_boot_admin_state(step_timeout)
    logger.info("Unified async initialization completed")
    return cert_available, services_ready, setup_ap_started, admin_configured


def _log_startup_environment_issues(issues: list[dict[str, Any]]) -> None:
    for issue in issues:
        logger.critical("  - %s: %s", issue["variable"], issue["message"])
        if issue.get("recommendation"):
            logger.critical("  Fix: %s", issue["recommendation"])


def validate_startup_environment():
    from api.infrastructure.configuration.enhanced_env_validator import (
        enhanced_env_validator,
    )
    from api.infrastructure.security.crypto_utils import CryptoUtils

    is_valid, validation_results = enhanced_env_validator.validate_all_variables()
    validation_summary = enhanced_env_validator.get_validation_summary()

    logger.debug("Enhanced Environment Validation Summary:")
    env_detection = validation_summary["environment_detection"]
    logger.debug(f"  Environment: {env_detection['detected_type']}")
    logger.debug(f"  Confidence: {env_detection['confidence_score']:.2f}")
    validation_results = validation_summary["validation_results"]
    logger.debug(
        f"  Variables Checked: {validation_results['total_variables_checked']}"
    )
    logger.debug(f"  Passed: {validation_results['total_passed']}")
    logger.debug(f"  Failed: {validation_results['total_failed']}")

    production_status = validation_summary["production_readiness"]
    logger.debug(f"  Production Ready: {production_status['is_ready']}")
    logger.debug(f"  Blocking Issues: {production_status['blocking_issues']}")

    security_status = validation_summary["security_status"]
    logger.debug(
        f"  Encryption Keys Validated: {security_status['encryption_keys_validated']}"
    )
    logger.debug(f"  Weak Keys Detected: {security_status['weak_keys_detected']}")
    logger.debug(f"  Default Keys Detected: {security_status['default_keys_detected']}")

    if not config.debug_mode:
        key_validation = CryptoUtils.validate_production_keys()

        if not key_validation["overall_valid"]:
            logger.critical("SECURITY CRITICAL: Production key validation failed!")
            for key_name, key_result in key_validation["keys"].items():
                if not key_result["valid"]:
                    logger.critical(f"Key {key_name}: {key_result.get('issues', [])}")
                    logger.critical(
                        f"Key {key_name} entropy: {key_result.get('entropy', 0):.2f}"
                    )
                    logger.critical(
                        f"Key {key_name} strength: {key_result.get('strength', 'unknown')}"
                    )
            is_valid = False

    critical_failures = validation_summary["critical_failures"]
    if len(critical_failures) > 0:
        logger.critical("CRITICAL SECURITY FAILURES DETECTED:")
        _log_startup_environment_issues(critical_failures)
        logger.critical(
            f"CRITICAL ERROR: {len(critical_failures)} critical security failures detected"
        )
        logger.critical("Cannot start application with critical security issues.")
        sys.exit(1)

    high_failures = validation_summary["high_priority_failures"]
    if not is_valid or len(high_failures) > 0:
        logger.critical("STARTUP FAILED: High priority environment validation errors:")
        _log_startup_environment_issues(high_failures)
        logger.critical(
            f"CRITICAL ERROR: {len(high_failures)} high priority environment validation errors"
        )
        sys.exit(1)

    env_inconsistencies = env_detection.get("inconsistencies", [])
    if env_inconsistencies:
        logger.warning("Environment detection inconsistencies:")
        for inconsistency in env_inconsistencies:
            logger.warning(f"  - {inconsistency}")

    if production_status["is_ready"]:
        logger.debug(
            "Enhanced environment validation completed successfully - Ready for deployment"
        )
        logger.debug("Environment validation passed - Application ready")
        logger.debug(f"Environment confidence: {env_detection['confidence_score']:.2f}")
    else:
        logger.warning(
            f"Environment validation passed with issues - Blocking issues: {production_status['blocking_issues']}"
        )
        logger.warning(
            f"Environment confidence: {env_detection['confidence_score']:.2f}"
        )

    for reason in env_detection.get("detection_reasons", []):
        logger.debug(f"Environment indicator: {reason}")


def run_preflight_diagnostics():
    logger.info("")

    try:
        sys.path.insert(0, str(PROJECT_ROOT / "scripts" / "diagnostics"))

        diagnostic_script = (
            Path(__file__).parent.parent
            / "scripts"
            / "diagnostics"
            / "preflight-check.py"
        )

        if not diagnostic_script.exists():
            logger.warning(
                "Pre-flight diagnostic script not found - skipping diagnostics"
            )
            logger.warning(f"  Expected at: {diagnostic_script}")
            return

        import subprocess

        result = subprocess.run(
            [sys.executable, str(diagnostic_script)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

        if result.stdout:
            print(result.stdout)

        if result.returncode != 0:
            logger.warning("Pre-flight diagnostics found issues:")
            from api.startup.preflight_report import preflight_failure_lines

            for line in preflight_failure_lines(result.stdout, result.stderr):
                logger.warning("  %s", line)
            logger.warning("  Application will attempt to continue, but may fail")
        else:
            logger.info("Pre-flight diagnostics passed")

    except Exception as e:
        logger.warning(f"Failed to run pre-flight diagnostics: {e}")
        logger.warning("  Continuing with startup...")

    logger.info("")


def check_redis_system_requirements() -> bool:
    try:
        with open("/proc/sys/vm/overcommit_memory", encoding="utf-8") as f:
            value = f.read().strip()
            if value != "1":
                logger.warning("=" * 80)
                logger.warning("REDIS SYSTEM REQUIREMENT WARNING")
                logger.warning("=" * 80)
                logger.warning(f"vm.overcommit_memory is set to {value} (should be 1)")
                logger.warning("Redis may be unstable without this setting")
                logger.warning("")
                logger.warning("To fix, run as root:")
                logger.warning("  sysctl vm.overcommit_memory=1")
                logger.warning("  echo 'vm.overcommit_memory = 1' >> /etc/sysctl.conf")
                logger.warning("=" * 80)
                return False
            logger.info("vm.overcommit_memory=1 (Redis requirement met)")
            return True
    except FileNotFoundError:
        logger.debug(
            "Cannot check vm.overcommit_memory (not Linux or /proc unavailable)"
        )
        return True
    except Exception as e:
        logger.debug(f"Failed to check vm.overcommit_memory: {e}")
        return True


def check_port_available(port: int, name: str) -> bool:
    import socket

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex(("127.0.0.1", port))
        sock.close()

        if result == 0:
            logger.critical(f"Port {port} ({name}) is already in use!")
            logger.critical(f"  Check with: netstat -tuln | grep {port}")
            logger.critical(f"  Or: lsof -i :{port}")
            return False
        logger.debug(f"Port {port} ({name}) is available")
        return True
    except Exception as e:
        logger.warning(f"Cannot check port {port}: {e}")
        return True


def detect_raspberry_pi() -> tuple:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            cpuinfo = f.read()

            if "Raspberry Pi 5" in cpuinfo:
                logger.info("Detected: Raspberry Pi 5 (optimal hardware)")
                return True, "Raspberry Pi 5"
            if "Raspberry Pi" in cpuinfo:
                model = "Unknown Raspberry Pi model"
                for line in cpuinfo.split("\n"):
                    if "Model" in line:
                        model = line.split(":")[1].strip()
                        break
                logger.warning(f"Detected: {model}")
                logger.warning("  GADNET is optimized for Raspberry Pi 5")
                logger.warning("  Some features may not work as expected")
                return False, model
            logger.info("ℹ️  Not Raspberry Pi hardware (generic Linux)")
            return False, "Generic Linux system"
    except FileNotFoundError:
        logger.debug("Cannot detect Raspberry Pi (/proc/cpuinfo not found)")
        return False, "Unknown system"
    except Exception as e:
        logger.debug(f"Failed to detect Raspberry Pi: {e}")
        return False, "Unknown system"


def check_directories():
    required_dirs = [
        "/var/log/gadnet",
        "/var/lib/gadnet",
        "/var/lib/gadnet/backups",
        "/etc/gadnet/certs",
    ]

    early_logger.info("⚙️  Checking required directories...")

    for dir_path in required_dirs:
        try:
            Path(dir_path).mkdir(parents=True, exist_ok=True)
            early_logger.info(f"  {dir_path} exists")
        except PermissionError:
            early_logger.warning(
                f"  ⚠ No permission to create {dir_path} - may fail later"
            )
        except Exception as e:
            early_logger.error(f"  ✗ Failed to create {dir_path}: {e}")

    early_logger.info("Directory check complete")

    early_logger.info("⚙️  Ensuring encrypted storage directories...")
    try:
        from api.startup import ensure_encrypted_storage_directories

        ensure_encrypted_storage_directories()
    except Exception as e:
        early_logger.warning(f"  ⚠ Failed to ensure encrypted storage directories: {e}")
        early_logger.warning(
            "  encrypted_file_backend will attempt to create directories on first use"
        )


def _check_server_prerequisites() -> None:
    from api.core.config import MAIN_HTTPS_PORT

    check_directories()

    logger.info("🔍 Detecting hardware platform...")
    detect_raspberry_pi()

    logger.info("🔍 Checking Redis system requirements...")
    check_redis_system_requirements()

    logger.info("🔍 Checking API port availability...")
    api_port = MAIN_HTTPS_PORT

    if not check_port_available(api_port, "GADNET API"):
        logger.critical("API port is not available. Cannot start GADNET.")
        logger.critical("  Stop the conflicting service or change API port")
        emergency_log(f"CRITICAL: API port {api_port} is in use - exiting")
        sys.exit(1)

    logger.info("API port is available")
    logger.info(
        "ℹ️  Redis connectivity will be checked during preflight diagnostics..."
    )

    logger.info("⚙️  Step 7/10: Validating startup environment...")
    validate_startup_environment()
    logger.info("Step 7/10: Startup environment validated")


def _require_startup_storage(services_ready: dict[str, Any]) -> None:
    if not services_ready["success"]:
        if services_ready["file_backend"]["available"]:
            logger.warning("")
            logger.warning("=" * 80)
            logger.warning(
                "DEGRADED MODE: Redis unavailable - starting with file storage only"
            )
            logger.warning("=" * 80)
            logger.warning(f"  Redis: {services_ready['redis']['status']}")
            logger.warning(
                f"  File Backend: {services_ready['file_backend']['status']}"
            )
            logger.warning("")
            logger.warning("LIMITATIONS IN DEGRADED MODE:")
            logger.warning("  • Slower performance (file I/O instead of Redis)")
            logger.warning("  • No caching capabilities")
            logger.warning("  • Limited concurrent users")
            logger.warning("  • Auto-reconnect will attempt Redis every 30s")
            logger.warning("")
            logger.warning(
                "RECOMMENDATION: Fix Redis and restart for full functionality"
            )
            logger.warning("  Fix: rc-service redis start")
            logger.warning("=" * 80)
            logger.info("Step 9/10: Services ready (degraded mode - file storage only)")
        else:
            logger.critical("")
            logger.critical("=" * 80)
            logger.critical("CRITICAL ERROR: No Storage Available")
            logger.critical("=" * 80)
            logger.critical("Cannot start gadnet without ANY storage backend!")
            logger.critical(f"  Redis: {services_ready['redis']['status']}")
            logger.critical(
                f"  File Backend: {services_ready['file_backend']['status']}"
            )
            logger.critical("")
            logger.critical("Admin configuration would fail and data would be lost.")
            logger.critical("")
            logger.critical(
                "Fix the issues above and restart: rc-service gadnet restart"
            )
            logger.critical("=" * 80)
            emergency_log("CRITICAL: No storage available - exiting")
            sys.exit(1)
    else:
        logger.info("Step 9/10: Critical services ready (full mode)")


def _prepare_server_mtls() -> bool:
    ca_bundle_path = Path(config.security.CA_BUNDLE_PATH)
    if not config.debug_mode and not ca_bundle_path.exists():
        logger.info("Creating CA bundle for SSL configuration...")
        ensure_ca_bundle_sync()

    from api.certificates import mtls_mode

    _mtls_decision = mtls_mode.decision()
    if _mtls_decision is None:
        _forced = mtls_mode.read_override(config.debug_mode)
        _mtls_decision = mtls_mode.MtlsDecision(
            bool(_forced), "override:on" if _forced else "undecided:off"
        )
        mtls_mode.set_decision(_mtls_decision)
    _mtls_enabled = _mtls_decision.enabled
    logger.info(
        f"mTLS setting: {'ENABLED' if _mtls_enabled else 'DISABLED'} "
        f"({_mtls_decision.reason})"
    )
    return _mtls_enabled


def _configure_client_ca_bundle(
    uvicorn_config: dict[str, Any],
    _mtls_enabled: bool,
) -> None:
    if _mtls_enabled:
        _ca_bundle = Path(config.security.CA_BUNDLE_PATH)
        if _ca_bundle.exists():
            uvicorn_config["ssl_ca_certs"] = str(_ca_bundle)
            logger.info(f"mTLS: CA bundle loaded from {_ca_bundle}")
        else:
            from api.certificates.mtls_mode import allow_missing_client_ca

            _allow_no_mtls = allow_missing_client_ca()
            if not _allow_no_mtls:
                raise RuntimeError(
                    "mTLS enabled but CA bundle not found - refusing to "
                    "disable mTLS silently. Restore the CA bundle at "
                    f"{_ca_bundle}, or set GADNET_ALLOW_NO_MTLS=1 to "
                    "explicitly run passkey-only without client certs."
                )
            logger.warning(
                f"mTLS bundle missing at {_ca_bundle} - DISABLED via "
                "GADNET_ALLOW_NO_MTLS=1 opt-in. Admin auth falls back to "
                "WebAuthn/JWT only."
            )
            uvicorn_config["ssl_cert_reqs"] = 0


def _require_server_certificates(
    uvicorn_config: dict[str, Any],
    cert_available: bool,
) -> None:
    if not cert_available:
        if config.debug_mode:
            logger.warning(
                "Development mode: SSL certificates unavailable, running in HTTP mode"
            )
            del uvicorn_config["ssl_keyfile"]
            del uvicorn_config["ssl_certfile"]
            uvicorn_config["port"] = 8080
            logger.info("Development mode: HTTP on port 8080, Admin panel on /admin/")
        else:
            logger.critical(
                "PRODUCTION SECURITY ERROR: SSL certificates unavailable and required in production"
            )
            logger.critical("Production deployment REQUIRES valid SSL certificates")
            logger.critical(
                "To fix: Ensure SSL certificates are properly configured or set ZT_ENVIRONMENT=development for testing"
            )
            emergency_log("CRITICAL: SSL certificates unavailable in production")
            raise RuntimeError(
                "SSL certificates required in production mode. Cannot start without HTTPS."
            )


def _build_uvicorn_config(
    cert_available: bool,
    _mtls_enabled: bool,
) -> dict[str, Any]:
    from api.certificates import certificate_manager
    from api.certificates.ssl_manager import STRICT_CIPHER_SUITES
    from api.core.config import MAIN_HTTPS_PORT, _get_system_value
    from api.infrastructure.middleware.http_protocol import BoundedHTTPProtocol

    uvicorn_config = {
        "app": "api.main:app",
        "host": config.network.API_HOST,
        "port": MAIN_HTTPS_PORT,
        "server_header": False,
        "ssl_keyfile": certificate_manager.key_path,
        "ssl_certfile": certificate_manager.cert_path,
        "reload": config.debug_mode
        and os.path.exists("/etc/gadnet/.first-boot-completed"),
        "log_level": config.logging.LOG_LEVEL.lower(),
        "access_log": True,
        "loop": (
            "uvloop" if sys.platform != "win32" else "asyncio"
        ),
        "http": BoundedHTTPProtocol,
        "limit_concurrency": _get_system_value("UVICORN_LIMIT_CONCURRENCY", 128, int),
        "workers": 1,
        "backlog": _get_system_value(
            "UVICORN_BACKLOG", 2048, value_type=int
        ),
        "timeout_keep_alive": _get_system_value(
            "UVICORN_KEEPALIVE_TIMEOUT", 30, value_type=int
        ),
        "timeout_graceful_shutdown": 30,
        "limit_max_requests": _get_system_value(
            "UVICORN_MAX_REQUESTS", 50000, value_type=int
        ),
        "ssl_version": 17,
        "ssl_cert_reqs": (
            1 if _mtls_enabled else 0
        ),
        "ssl_ciphers": STRICT_CIPHER_SUITES,
    }
    _configure_client_ca_bundle(uvicorn_config, _mtls_enabled)
    _require_server_certificates(uvicorn_config, cert_available)
    return uvicorn_config


def _register_first_boot_exit_marker() -> None:
    import atexit

    def mark_boot_on_exit():
        from api.startup.first_boot import mark_first_boot_complete

        try:
            mark_first_boot_complete({"startup_completed": "true"})
        except Exception as error:
            logger.debug(f"First boot marker could not be written: {error}")

    atexit.register(mark_boot_on_exit)
    logger.debug("Registered atexit handler for the first-boot marker")


def _configure_optional_pq_tls(
    ctx: "SSLContext",
    build_pq_ssl_context: Callable[..., "SSLContext | None"],
    install_pq_sni_callback: Callable[..., None],
) -> None:
    try:
        from api.certificates.internal_ca import (  # noqa: PLC0415
            InternalCAManager,
        )
        from api.core.config import (  # noqa: PLC0415
            get_config,
        )

        sec = get_config().security
        if getattr(sec, "PQ_LISTENER_ENABLED", False):
            ca_mgr = InternalCAManager()
            passphrase = ca_mgr._get_or_create_key_passphrase()
            pq_ctx = build_pq_ssl_context(
                cert_path=sec.CA_PQ_SERVER_CERT_PATH,
                key_path=sec.CA_PQ_SERVER_KEY_PATH,
                passphrase=passphrase,
            )
            if pq_ctx is not None:
                install_pq_sni_callback(
                    classical_ctx=ctx,
                    pq_ctx=pq_ctx,
                    pq_hostnames=frozenset({sec.CA_PQ_SERVER_HOSTNAME}),
                )
                logger.info(
                    "PQ TLS dual-chain ARMED: SNI=%s serves "
                    "ML-DSA-65 leaf; default SNI keeps classical "
                    "EC P-384 leaf (PQC-A-ext T1-2 Phase 2)",
                    sec.CA_PQ_SERVER_HOSTNAME,
                )
            else:
                from api.certificates.ssl_manager import (  # noqa: PLC0415
                    get_pq_ssl_build_error,
                )

                logger.error(
                    "PQ_LISTENER_ENABLED=true but the ML-DSA-65 "
                    "leaf chain could not be loaded (cert=%s "
                    "key=%s): %s. SNI=%s WILL silently serve the "
                    "classical leaf — browsers reject the "
                    "hostname mismatch. Resolve the PQ CA "
                    "bring-up (check audit log for "
                    "pqc_ca_init_failed / pqc_leaf_init_failed) "
                    "or set PQ_LISTENER_ENABLED=false.",
                    sec.CA_PQ_SERVER_CERT_PATH,
                    sec.CA_PQ_SERVER_KEY_PATH,
                    get_pq_ssl_build_error() or "unknown reason",
                    sec.CA_PQ_SERVER_HOSTNAME,
                )
    except Exception as exc:
        logger.warning(
            "PQ TLS dual-chain setup failed (classical chain " "serving alone): %s",
            exc,
        )


def _install_uvicorn_tls_factory(uvicorn_config: dict[str, Any]) -> None:
    if "ssl_keyfile" in uvicorn_config:
        import ssl as _ssl

        import uvicorn.config as _uvicorn_config

        from api.certificates.ssl_manager import (
            apply_http_alpn,
            apply_ocsp_stapling,
            apply_strict_tls_options,
            build_pq_ssl_context,
            install_pq_sni_callback,
            refresh_ocsp_staple,
            validate_tls_posture_against_declared,
        )
        from api.certificates.tls_groups import install_negotiated_group_capture

        _original_create_ssl_context = _uvicorn_config.create_ssl_context
        _server_cert_path = uvicorn_config.get("ssl_certfile")

        def _gadnet_create_ssl_context(
            *args: object, **kwargs: object
        ) -> _ssl.SSLContext:
            ctx = _original_create_ssl_context(*args, **kwargs)
            ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
            apply_strict_tls_options(ctx)
            validate_tls_posture_against_declared(ctx)
            apply_http_alpn(ctx)
            if _server_cert_path:
                apply_ocsp_stapling(ctx, _server_cert_path)

            _configure_optional_pq_tls(
                ctx, build_pq_ssl_context, install_pq_sni_callback
            )
            install_negotiated_group_capture(ctx)
            return ctx

        _uvicorn_config.create_ssl_context = _gadnet_create_ssl_context
        logger.info(
            "TLS hardening: minimum_version=TLSv1_2, "
            "OP_NO_TICKET|OP_NO_COMPRESSION|OP_NO_RENEGOTIATION, "
            "TLS 1.3 ciphersuites enforced via apply_strict_tls_options "
            "(RFC 9325 + RFC 7525 + RFC 8446 §B.4 / Group F PKI-HIGH-06)"
        )

        if _server_cert_path:

            async def _initial_staple_refresh() -> None:
                try:
                    await refresh_ocsp_staple(_server_cert_path)
                except Exception as exc:
                    logger.debug(
                        "Initial OCSP staple refresh failed (%s); "
                        "TLS handshakes proceed without staple",
                        exc,
                    )

            del _initial_staple_refresh


def _log_startup_certificate_chain(uvicorn_config: dict[str, Any]) -> None:
    if "ssl_certfile" in uvicorn_config:
        try:
            cert_file = Path(uvicorn_config["ssl_certfile"])
            logger.info("")
            logger.info("🔍 SSL Certificate Chain Validation:")
            if cert_file.exists():
                with open(cert_file, "rb") as f:
                    cert_data = f.read()
                cert_count = cert_data.count(b"-----BEGIN CERTIFICATE-----")
                logger.info(f"  Certificate file: {cert_file}")
                logger.info(f"  Certificates in chain: {cert_count}")
                if cert_count < 2:
                    logger.warning("=" * 60)
                    logger.warning(
                        "  SSL CHAIN WARNING: Intermediate CA may be MISSING!"
                    )
                    logger.warning("  Android requires: Server Cert + Intermediate CA")
                    logger.warning("  This causes 'certificate not trusted' errors!")
                    logger.warning("=" * 60)
                else:
                    logger.info("  Chain status: COMPLETE (Server + Intermediate CA)")
                from cryptography import x509

                from api.certificates.manager import _verify_cert_signature

                chain_certs = []
                pem_blocks = cert_data.split(b"-----END CERTIFICATE-----")
                for i, block in enumerate(pem_blocks):
                    if b"-----BEGIN CERTIFICATE-----" in block:
                        pem = block + b"-----END CERTIFICATE-----"
                        try:
                            cert = x509.load_pem_x509_certificate(pem)
                            chain_certs.append(cert)
                            is_ca = False
                            try:
                                bc = cert.extensions.get_extension_for_oid(
                                    x509.oid.ExtensionOID.BASIC_CONSTRAINTS
                                )
                                is_ca = bc.value.ca
                            except x509.ExtensionNotFound as _silent_err:
                                _audit_silent_logger.debug(
                                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                                )
                            cert_type = "CA" if is_ca else "Server"
                            logger.info(
                                f"  Chain[{i}]: [{cert_type}] {cert.subject.rfc4514_string()}"
                            )
                        except Exception as parse_err:
                            logger.warning(f"  Chain[{i}]: Parse error: {parse_err}")
                if len(chain_certs) >= 2:
                    if _verify_cert_signature(chain_certs[0], chain_certs[1]):
                        logger.info(
                            "  Chain signature: Server cert verified by Intermediate CA"
                        )
                    else:
                        logger.error(
                            "  Chain signature FAILED: Server cert NOT signed by Intermediate CA"
                        )
                    from api.core.config import IS_DEVELOPMENT, IS_WINDOWS

                    root_ca_path = (
                        Path("./config/ca/root_ca.crt")
                        if IS_WINDOWS or IS_DEVELOPMENT
                        else Path("/etc/gadnet/ca/root_ca.crt")
                    )
                    if root_ca_path.exists():
                        with open(root_ca_path, "rb") as rf:
                            root_cert = x509.load_pem_x509_certificate(rf.read())
                        if _verify_cert_signature(chain_certs[1], root_cert):
                            logger.info(
                                "  Chain signature: Intermediate CA verified by Root CA"
                            )
                        else:
                            logger.error(
                                "  Chain signature FAILED: Intermediate CA NOT signed by Root CA"
                            )
                    else:
                        logger.warning(
                            f"  Root CA not found at {root_ca_path} - cannot verify full chain"
                        )
            else:
                logger.warning(f"  Certificate file not found: {cert_file}")
        except Exception as ssl_debug_err:
            logger.warning(f"  SSL chain validation error: {ssl_debug_err}")


def _validate_server_process(uvicorn_config: dict[str, Any]) -> None:
    logger.info("=" * 80)
    logger.info("Launching uvicorn; waiting for application lifespan initialization")
    logger.info(f"  Process ID: {os.getpid()}")
    logger.info(f"  Parent PID: {(os.getppid() if hasattr(os, 'getppid') else 'N/A')}")
    logger.info(f"  Workers configured: {uvicorn_config.get('workers', 1)}")
    logger.info(f"  Reload mode: {uvicorn_config.get('reload', False)}")
    logger.info("=" * 80)
    if uvicorn_config.get("workers", 1) != 1:
        fatal_startup_error(
            f"Multiple workers ({uvicorn_config.get('workers')}) detected - GADNET requires single-worker mode",
            troubleshooting=[
                "Check config/app.yaml and ensure 'workers: 1'",
                "Multi-worker mode causes race conditions during initialization:",
                "  - Multiple processes generate different secrets",
                "  - Concurrent certificate generation conflicts",
                "  - File write conflicts in .env and cert files",
                "  - Redis connection pool exhaustion",
                "For scaling, use a load balancer with multiple GADNET instances instead",
            ],
        )
    uvicorn_config["workers"] = 1
    logger.info("Worker validation passed - single process mode enforced")


def main():
    emergency_log(
        f"main() function called - PID: {os.getpid()}, Parent: {os.getppid() if hasattr(os, 'getppid') else 'N/A'}"
    )

    try:
        _check_server_prerequisites()

        logger.info("")
        logger.info("=" * 80)
        logger.info("⚙️  Step 8/10: Running unified async initialization...")
        logger.info("=" * 80)

        if hasattr(asyncio, "run"):
            cert_available, services_ready, setup_ap_started, admin_configured = (
                asyncio.run(async_startup())
            )
        else:
            loop = asyncio.get_event_loop()
            cert_available, services_ready, setup_ap_started, admin_configured = (
                loop.run_until_complete(async_startup())
            )

        logger.info("⚙️  Step 9/10: Running pre-flight diagnostics...")
        run_preflight_diagnostics()

        _require_startup_storage(services_ready)

        if setup_ap_started:
            logger.info("  Setup AP active - server will be accessible via Setup WiFi")

        logger.info("")
        logger.info("⚙️  Step 10/10: Configuring GADNET server...")

        _mtls_enabled = _prepare_server_mtls()

        uvicorn_config = _build_uvicorn_config(cert_available, _mtls_enabled)

        logger.info("Step 10/10: GADNET server starting...")
        logger.info(f"  Host: {uvicorn_config['host']}")
        logger.info(f"  Port: {uvicorn_config['port']}")
        logger.info(
            f"  SSL: {'Enabled' if 'ssl_keyfile' in uvicorn_config else 'Disabled (dev mode)'}"
        )

        _log_startup_certificate_chain(uvicorn_config)

        logger.info("")
        logger.info("=" * 80)
        logger.info(
            "GADNET pre-flight checks passed; application initialization is pending"
        )
        logger.info("=" * 80)

        _register_first_boot_exit_marker()

        _validate_server_process(uvicorn_config)

        _install_uvicorn_tls_factory(uvicorn_config)

        from api.infrastructure.middleware.access_log import (
            install_uvicorn_access_redaction,
        )

        install_uvicorn_access_redaction()
        uvicorn.run(**uvicorn_config)

    except Exception as e:
        emergency_log("=" * 80)
        emergency_log(f"CRITICAL: Main startup failed: {e}")
        emergency_log(f"CRITICAL: Exception type: {type(e).__name__}")
        emergency_log("=" * 80)

        import traceback

        stack_trace = traceback.format_exc()
        emergency_log(f"Stack trace:\n{stack_trace}")

        print("=" * 80, file=sys.stderr)
        print("CRITICAL ERROR DURING STARTUP", file=sys.stderr)
        print("=" * 80, file=sys.stderr)
        print(f"Error: {e}", file=sys.stderr)
        print(f"\nStack trace:\n{stack_trace}", file=sys.stderr)
        print("=" * 80, file=sys.stderr)
        print(f"Emergency log: {EMERGENCY_LOG}", file=sys.stderr)
        print("=" * 80, file=sys.stderr)

        sys.exit(1)


def _gdpr_cli_parser():
    import argparse

    parser = argparse.ArgumentParser(
        prog="gadnet gdpr",
        description="GDPR subject-rights (DSAR) operations: export / erase",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    def _add_ident(p: argparse.ArgumentParser) -> None:
        p.add_argument("--mac", help="MAC address of the device")
        p.add_argument("--device-uuid", help="Device UUID")
        p.add_argument("--user", help="Username")
        p.add_argument("--email", help="Email address")
        p.add_argument("--cert-serial", help="Certificate serial")

    p_export = sub.add_parser("export", help="Export all data about one subject")
    _add_ident(p_export)
    p_export.add_argument(
        "--output",
        "-o",
        required=True,
        help="Path to write the signed JSON export to",
    )

    p_erase = sub.add_parser("erase", help="Erase all data about one subject")
    _add_ident(p_erase)
    p_erase.add_argument(
        "--mode",
        choices=("delete", "pseudonymize"),
        default="delete",
        help="'delete' removes keys; 'pseudonymize' keeps keys with PII hashed",
    )
    p_erase.add_argument(
        "--yes",
        action="store_true",
        help="Confirm — required because erase is irreversible",
    )
    return parser


def _gdpr_cli(argv: list[str]) -> int:
    import asyncio
    import json as _json

    parser = _gdpr_cli_parser()
    args = parser.parse_args(argv)

    from api.core.exceptions import StorageError
    from api.infrastructure.gdpr.dsar import (
        DSARError,
        EraseMode,
        erase_subject,
        export_subject,
        record_audit,
        resolve_subject,
    )

    async def _run() -> int:
        try:
            subject = await resolve_subject(
                mac=args.mac,
                device_uuid=args.device_uuid,
                username=args.user,
                email=args.email,
                cert_serial=args.cert_serial,
            )
        except DSARError as e:
            print(f"DSAR error: {e}", file=sys.stderr)
            return 2
        except StorageError:
            print("DSAR storage reads could not be confirmed.", file=sys.stderr)
            return 5

        if args.action == "export":
            try:
                payload = await export_subject(subject)
            except StorageError:
                print("DSAR storage reads could not be confirmed.", file=sys.stderr)
                return 5
            Path(args.output).write_text(
                _json.dumps(payload, indent=2, default=str),
                encoding="utf-8",
            )
            await record_audit(
                "dsar.export.executed",
                {
                    "subject": subject.as_label(),
                    "records": len(payload["records"]),
                    "hmac_sha256": payload["integrity"]["hmac_sha256"],
                    "output": args.output,
                    "source": "cli",
                },
            )
            print(
                f"Exported {len(payload['records'])} records for "
                f"{subject.as_label()} -> {args.output}"
            )
            print(f"hmac_sha256: {payload['integrity']['hmac_sha256']}")
            return 0

        if args.action == "erase":
            if not args.yes:
                print(
                    "Refusing to erase without --yes (erase is irreversible)",
                    file=sys.stderr,
                )
                return 3
            manifest = await erase_subject(subject, mode=EraseMode(args.mode))
            await record_audit(
                "dsar.erase.executed",
                {
                    "subject": subject.as_label(),
                    "mode": manifest["mode"],
                    "deleted": len(manifest["deleted"]),
                    "pseudonymized": len(manifest["pseudonymized"]),
                    "failed": len(manifest["failed"]),
                    "complete": manifest["complete"],
                    "source": "cli",
                },
            )
            print(
                f"Erase mode={manifest['mode']}: "
                f"deleted={len(manifest['deleted'])} "
                f"pseudonymized={len(manifest['pseudonymized'])} "
                f"failed={len(manifest['failed'])} "
                f"complete={manifest['complete']}"
            )
            return 0 if manifest["complete"] else 4

        parser.print_help()
        return 1

    return asyncio.run(_run())


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "gdpr":
        sys.exit(_gdpr_cli(sys.argv[2:]))
    main()
