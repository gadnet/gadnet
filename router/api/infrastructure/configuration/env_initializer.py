#!/usr/bin/env python3

import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

from api.project_paths import PROJECT_ROOT

try:
    import grp
    import pwd

    HAS_UNIX_PERMS = True
except ImportError:
    pwd = None
    grp = None
    HAS_UNIX_PERMS = False

from ...core.config import (
    FIRST_BOOT_MARKER,
    IS_PRODUCTION,
    _data_subpath,
    _resolve_env_file,
)
from ...infrastructure.logging.logger_factory import get_module_logger
from ..security.crypto_utils import CryptoUtils

_security_init_logged = False

_DEPLOYMENT_ENV_SYMLINK = Path("/opt/gadnet/.env")

_API_PACKAGE_DIR = Path(__file__).parents[2]


def _set_env_secret(name: str, value: str) -> None:
    if not value:
        raise ValueError(f"empty secret for env var {name!r}")
    os.environ[name] = value
    get_module_logger(__name__).debug(
        f"env-secret set: {name} (length: {len(value)} chars)"
    )


class _EnvironmentRollbackError(RuntimeError):
    pass


def _restore_env_values(previous: dict[str, str | None]) -> None:
    failed = False
    for name, value in previous.items():
        try:
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        except Exception:
            failed = True
    if failed:
        raise _EnvironmentRollbackError(
            "Previous environment values could not be restored"
        ) from None


def _restore_env_snapshot(previous: dict[str, str]) -> None:
    changed = {
        name: previous.get(name)
        for name in set(previous) | set(os.environ)
        if previous.get(name) != os.environ.get(name)
    }
    _restore_env_values(changed)


class EnvironmentInitializer:

    CRITICAL_SECRETS = [
        "JWT_SECRET_KEY",
        "ENCRYPTION_KEY",
        "ZT_FILE_ENCRYPTION_KEY",
        "ZT_FILE_STORAGE_SALT",
        "ZT_BACKUP_ENCRYPTION_KEY",
        "API_SECRET_KEY",
        "ZT_PIN_PEPPER",
        "ZT_PIN_HMAC_SECRET",
        "REDIS_PASSWORD",
    ]

    def __init__(self):
        self.project_root = PROJECT_ROOT
        resolved = Path(_resolve_env_file())
        self.env_path = (
            resolved if resolved.is_absolute() else self.project_root / resolved
        )
        self.generator_script = (
            self.project_root / "scripts" / "setup" / "generate-secure-env.py"
        )
        self.validation_results = {}

        self._load_env_file()

    def check_environment_readiness(self) -> tuple[bool, dict]:
        get_module_logger(__name__).info("🔍 Checking environment readiness...")

        get_module_logger(__name__).info(f"   Process ID: {os.getpid()}")

        results: dict[str, Any] = {
            "ready": False,
            "missing_secrets": [],
            "weak_secrets": [],
            "validation_details": {},
            "recommendations": [],
            "environment_loaded": False,
        }

        secrets = {name: os.getenv(name) for name in self.CRITICAL_SECRETS}
        env_secrets_found = sum(bool(value) for value in secrets.values())

        if env_secrets_found == 0:
            get_module_logger(__name__).critical(
                "❌ CRITICAL: NO secrets found in environment!"
            )
            get_module_logger(__name__).critical(
                "   This indicates .env file was NOT loaded properly"
            )
            get_module_logger(__name__).critical(f"   Expected path: {self.env_path}")
            get_module_logger(__name__).critical(
                f"   File exists: {self.env_path.exists()}"
            )
            results["recommendations"].append(
                "FATAL: Environment not loaded - check .env file path and permissions"
            )
            return False, results

        results["environment_loaded"] = True
        get_module_logger(__name__).info(
            f"✅ Found {env_secrets_found}/{len(self.CRITICAL_SECRETS)} secrets in environment"
        )

        for secret_name, value in secrets.items():
            if not value:
                results["missing_secrets"].append(secret_name)
                results["validation_details"][secret_name] = {
                    "status": "missing",
                    "message": f"{secret_name} is not set",
                }
                get_module_logger(__name__).error(
                    f"❌ {secret_name}: MISSING in environment"
                )
                get_module_logger(__name__).debug(
                    f"   Available env vars starting with ZT_: {[k for k in os.environ.keys() if k.startswith('ZT_')][:5]}"
                )
            else:
                key_type = self._get_key_type(secret_name)
                validation = CryptoUtils.validate_key_strength(value, key_type)

                results["validation_details"][secret_name] = validation

                if not validation["valid"]:
                    results["weak_secrets"].append(secret_name)
                    get_module_logger(__name__).error(
                        f"❌ {secret_name}: VALIDATION FAILED"
                    )
                    get_module_logger(__name__).error(f"   Type: {key_type}")
                    get_module_logger(__name__).error(
                        "   Status: Regeneration required"
                    )
                else:
                    get_module_logger(__name__).info(f"✅ {secret_name}: SECURE")
                    get_module_logger(__name__).debug(
                        f"   Type: {key_type}, Status: SECURE"
                    )

        results["ready"] = (
            len(results["missing_secrets"]) == 0 and len(results["weak_secrets"]) == 0
        )

        if results["missing_secrets"]:
            results["recommendations"].append(
                f"Missing {len(results['missing_secrets'])} critical secrets"
            )

        if results["weak_secrets"]:
            results["recommendations"].append(
                f"Found {len(results['weak_secrets'])} weak secrets that need regeneration"
            )

        return results["ready"], results

    def _get_key_type(self, secret_name: str) -> str:
        if "JWT" in secret_name:
            return "jwt"
        if "ENCRYPTION" in secret_name or "ENCRYPT" in secret_name:
            return "encryption"
        if "API" in secret_name:
            return "api_key"
        if "PASSWORD" in secret_name:
            return "password"
        return "general"

    def fix_env_permissions(self) -> tuple[bool, str]:
        if sys.platform == "win32":
            return False, "Permission auto-fix not available on Windows"

        try:
            config_env_path = Path("/etc/gadnet/config.env")
            symlink_path = _DEPLOYMENT_ENV_SYMLINK
            is_deployment = config_env_path.exists() or symlink_path.exists()

            if not is_deployment:
                return self._check_development_env_permissions()

            if symlink_path.exists() and not symlink_path.is_symlink():
                return False, (
                    f"Deployment env path {symlink_path} is not a symlink; "
                    "preserve the existing entry and resolve the conflict manually"
                )

            get_module_logger(__name__).info(
                "🔧 Attempting to fix .env permission issues..."
            )

            fixed_issues = []
            remaining_issues = []

            self._fix_env_group(fixed_issues, remaining_issues)

            self._fix_env_file_permissions(
                config_env_path, fixed_issues, remaining_issues
            )

            self._fix_env_symlink(
                config_env_path, symlink_path, fixed_issues, remaining_issues
            )

            if fixed_issues and not remaining_issues:
                message = (
                    "✅ All permission issues fixed automatically:\n   "
                    + "\n   ".join(fixed_issues)
                )
                get_module_logger(__name__).info(message)
                return True, message
            if fixed_issues and remaining_issues:
                message = (
                    "⚠️  Some issues fixed, but manual intervention needed:\n"
                    "Fixed:\n   " + "\n   ".join(fixed_issues) + "\n"
                    "Remaining issues:\n   " + "\n   ".join(remaining_issues)
                )
                get_module_logger(__name__).warning(message)
                return False, message
            if remaining_issues:
                message = (
                    "❌ Permission issues detected (requires sudo):\n   "
                    + "\n   ".join(remaining_issues)
                )
                get_module_logger(__name__).error(message)
                return False, message
            return True, "No permission issues detected"

        except Exception as e:
            error_msg = f"❌ Error during permission fix attempt: {e}"
            get_module_logger(__name__).error(error_msg)
            return False, error_msg

    def _check_development_env_permissions(self) -> tuple[bool, str]:
        if not self.env_path.exists():
            return False, f".env file not found at {self.env_path}"

        if not os.access(self.env_path, os.R_OK):
            current_user = os.getenv("USER", "unknown")
            file_stat = self.env_path.stat()
            perms = oct(file_stat.st_mode)[-3:]

            return False, (
                f"❌ Permission denied reading {self.env_path}\n"
                f"   Current user: {current_user}\n"
                f"   File permissions: {perms}\n"
                f"   Fix: ensure this user owns the file, then chmod 600 {self.env_path}"
            )

        return True, "Development .env is readable"

    def _fix_env_group(
        self, fixed_issues: list[str], remaining_issues: list[str]
    ) -> None:
        if not HAS_UNIX_PERMS:
            get_module_logger(__name__).debug(
                "Skipping Unix permission checks on Windows"
            )
        else:
            try:
                if not self._is_gadnet_group_member():
                    if (
                        hasattr(os, "geteuid") and os.geteuid() == 0
                    ):  # pylint: disable=no-member
                        try:
                            subprocess.run(
                                ["usermod", "-a", "-G", "gadnet", "gadnet"],
                                check=True,
                                capture_output=True,
                            )
                            if not self._is_gadnet_group_member():
                                remaining_issues.append(
                                    "Gadnet group membership change was not confirmed"
                                )
                                return
                            fixed_issues.append("Added gadnet user to gadnet group")
                            get_module_logger(__name__).info(
                                "✅ Fixed: Added gadnet user to gadnet group"
                            )
                        except subprocess.CalledProcessError as e:
                            remaining_issues.append(
                                f"Failed to add user to group: {e.stderr.decode()}"
                            )
                    else:
                        remaining_issues.append(
                            "gadnet user not in gadnet group. Fix: sudo usermod -a -G gadnet gadnet"
                        )
            except KeyError:
                remaining_issues.append("gadnet user or group does not exist")
            except OSError as exc:
                remaining_issues.append(
                    f"Unable to repair or verify gadnet group membership: {type(exc).__name__}"
                )

    def _is_gadnet_group_member(self) -> bool:
        user = pwd.getpwnam("gadnet")
        group = grp.getgrnam("gadnet")
        return user.pw_gid == group.gr_gid or user.pw_name in group.gr_mem

    def _fix_env_file_permissions(
        self,
        config_env_path: Path,
        fixed_issues: list[str],
        remaining_issues: list[str],
    ) -> None:
        if config_env_path.exists():
            file_stat = config_env_path.lstat()
            if not stat.S_ISREG(file_stat.st_mode):
                remaining_issues.append(f"{config_env_path} is not a regular file")
                return
            current_perms = stat.S_IMODE(file_stat.st_mode)
            expected_perms = 0o640

            if HAS_UNIX_PERMS:
                try:
                    root_uid = pwd.getpwnam("root").pw_uid
                    gadnet_gid = grp.getgrnam("gadnet").gr_gid

                    needs_chmod = current_perms != expected_perms
                    needs_chown = (
                        file_stat.st_uid != root_uid or file_stat.st_gid != gadnet_gid
                    )

                    if needs_chmod or needs_chown:
                        if (
                            hasattr(os, "geteuid") and os.geteuid() == 0
                        ):  # pylint: disable=no-member
                            try:
                                self._repair_env_file_descriptor(
                                    config_env_path,
                                    file_stat,
                                    (root_uid, gadnet_gid),
                                    expected_perms,
                                )

                                if needs_chmod:
                                    fixed_issues.append(
                                        f"Set permissions on {config_env_path} to 640"
                                    )
                                    get_module_logger(__name__).info(
                                        f"✅ Fixed: Set {config_env_path} permissions to 640"
                                    )
                                if needs_chown:
                                    fixed_issues.append(
                                        f"Set ownership on {config_env_path} to root:gadnet"
                                    )
                                    get_module_logger(__name__).info(
                                        f"✅ Fixed: Set {config_env_path} ownership to root:gadnet"
                                    )
                            except OSError as e:
                                remaining_issues.append(
                                    f"Failed to fix {config_env_path}: {e}"
                                )
                        else:
                            remaining_issues.append(
                                f"Incorrect permissions/ownership on {config_env_path}. "
                                f"Fix: sudo chmod 640 {config_env_path} && sudo chown root:gadnet {config_env_path}"
                            )
                except KeyError as e:
                    remaining_issues.append(f"User/group lookup failed: {e}")
        else:
            remaining_issues.append(f"{config_env_path} does not exist")

    def _repair_env_file_descriptor(
        self,
        path: Path,
        initial: os.stat_result,
        owner: tuple[int, int],
        mode: int,
    ) -> None:
        descriptor = os.open(
            path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        )
        try:
            observed = os.fstat(descriptor)
            if not stat.S_ISREG(observed.st_mode) or (
                observed.st_dev,
                observed.st_ino,
            ) != (initial.st_dev, initial.st_ino):
                raise OSError("Config file changed before permission repair")
            if stat.S_IMODE(observed.st_mode) != mode:
                os.fchmod(descriptor, mode)
            if (observed.st_uid, observed.st_gid) != owner:
                os.fchown(descriptor, *owner)

            confirmed = os.fstat(descriptor)
            current_path = path.lstat()
            if not stat.S_ISREG(current_path.st_mode) or (
                current_path.st_dev,
                current_path.st_ino,
            ) != (confirmed.st_dev, confirmed.st_ino):
                raise OSError("Config path changed during permission repair")
            if (
                stat.S_IMODE(confirmed.st_mode) != mode
                or (confirmed.st_uid, confirmed.st_gid) != owner
                or stat.S_IMODE(current_path.st_mode) != mode
                or (current_path.st_uid, current_path.st_gid) != owner
            ):
                raise OSError("Config file permission repair was not confirmed")
        finally:
            os.close(descriptor)

    def _fix_env_symlink(
        self,
        config_env_path: Path,
        symlink_path: Path,
        fixed_issues: list[str],
        remaining_issues: list[str],
    ) -> None:
        if symlink_path.is_relative_to(_API_PACKAGE_DIR):
            remaining_issues.append(
                f"Refusing to manage env symlink inside the api/ package: "
                f"{symlink_path}. Set GADNET_DEV_ENV_FILE for local dev "
                f"(see dev/README.md)."
            )
        elif config_env_path.exists():
            if not symlink_path.exists():
                self._create_env_symlink(
                    config_env_path, symlink_path, fixed_issues, remaining_issues
                )
            elif symlink_path.is_symlink():
                actual_target = symlink_path.resolve()
                if actual_target != config_env_path.resolve():
                    if (hasattr(os, "geteuid") and os.geteuid() == 0) or os.access(
                        symlink_path.parent, os.W_OK
                    ):
                        try:
                            symlink_path.unlink()
                            symlink_path.symlink_to(config_env_path)

                            if not self._ensure_env_symlink_owner(
                                symlink_path, fixed_issues, remaining_issues
                            ):
                                return

                            fixed_issues.append(
                                f"Fixed symlink target: {symlink_path} -> {config_env_path}"
                            )
                            get_module_logger(__name__).info(
                                "✅ Fixed: Corrected symlink target"
                            )
                        except (OSError, KeyError) as e:
                            remaining_issues.append(
                                f"Failed to fix symlink target: {e}"
                            )
                    else:
                        remaining_issues.append(
                            f"Symlink points to wrong target: {actual_target} (expected {config_env_path}). "
                            f"Fix: sudo ln -sf {config_env_path} {symlink_path}"
                        )
                else:
                    self._ensure_env_symlink_owner(
                        symlink_path, fixed_issues, remaining_issues
                    )

    def _create_env_symlink(
        self,
        config_env_path: Path,
        symlink_path: Path,
        fixed_issues: list[str],
        remaining_issues: list[str],
    ) -> None:
        # pylint: disable=no-member
        if (hasattr(os, "geteuid") and os.geteuid() == 0) or os.access(
            symlink_path.parent, os.W_OK
        ):
            try:
                if symlink_path.is_symlink():
                    symlink_path.unlink()

                symlink_path.symlink_to(config_env_path)

                if HAS_UNIX_PERMS:
                    if not self._ensure_env_symlink_owner(
                        symlink_path, fixed_issues, remaining_issues
                    ):
                        return
                    fixed_issues.append(
                        f"Created symlink {symlink_path} -> {config_env_path}"
                    )
                    get_module_logger(__name__).info(
                        f"✅ Fixed: Created symlink {symlink_path} -> {config_env_path}"
                    )
                else:
                    fixed_issues.append(
                        f"Created symlink {symlink_path} -> {config_env_path} (Windows)"
                    )
                    get_module_logger(__name__).info(
                        f"✅ Fixed: Created symlink {symlink_path} -> {config_env_path}"
                    )
            except OSError as e:
                remaining_issues.append(f"Failed to create symlink: {e}")
        else:
            remaining_issues.append(
                f"Symlink {symlink_path} missing. "
                f"Fix: sudo ln -sf {config_env_path} {symlink_path} && sudo chown -h gadnet:gadnet {symlink_path}"
            )

    def _ensure_env_symlink_owner(
        self,
        symlink_path: Path,
        fixed_issues: list[str],
        remaining_issues: list[str],
    ) -> bool:
        if not HAS_UNIX_PERMS:
            return True
        try:
            gadnet_uid = pwd.getpwnam("gadnet").pw_uid
            gadnet_gid = grp.getgrnam("gadnet").gr_gid
            observed = symlink_path.lstat()
            if not stat.S_ISLNK(observed.st_mode):
                raise OSError("Env path is no longer a symlink")
            if (observed.st_uid, observed.st_gid) == (gadnet_uid, gadnet_gid):
                return True

            os.lchown(symlink_path, gadnet_uid, gadnet_gid)
            confirmed = symlink_path.lstat()
            if not stat.S_ISLNK(confirmed.st_mode) or (
                confirmed.st_uid,
                confirmed.st_gid,
            ) != (gadnet_uid, gadnet_gid):
                raise OSError("Symlink ownership change was not confirmed")
            fixed_issues.append(
                f"Set ownership on symlink {symlink_path} to gadnet:gadnet"
            )
            return True
        except (KeyError, OSError) as exc:
            remaining_issues.append(f"Failed to set symlink ownership: {exc}")
            return False

    def _secret_generation_allowed(self) -> bool:
        markers = (FIRST_BOOT_MARKER, _data_subpath(".secrets-generated"))
        for marker in markers:
            try:
                Path(marker).lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                get_module_logger(__name__).error(
                    "Cannot confirm secret generation safety (%s)", type(exc).__name__
                )
                return False
            get_module_logger(__name__).critical(
                "Automatic secret generation disabled: deployment marker exists (%s)",
                marker,
            )
            return False
        return True

    def auto_generate_secrets(self, dry_run: bool = False) -> bool:
        if not dry_run and not self._secret_generation_allowed():
            return False
        get_module_logger(__name__).info("🔐 Auto-generating secure secrets...")
        if not self.generator_script.exists():
            get_module_logger(__name__).error(
                f"Generator script not found: {self.generator_script}"
            )
            return False
        try:
            cmd = [
                sys.executable,
                str(self.generator_script),
                "--env-file",
                str(self.env_path),
            ]
            if dry_run:
                cmd.append("--dry-run")
            env = os.environ.copy()
            env["PYTHONPATH"] = str(_API_PACKAGE_DIR)
            get_module_logger(__name__).info(f"Running: {' '.join(cmd)}")
            result = subprocess.run(
                cmd,
                cwd=str(self.project_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=30,
                check=False,
            )
            if result.returncode == 0:
                get_module_logger(__name__).info(
                    "✅ Secret generation completed successfully"
                )
                if result.stdout:
                    for line in result.stdout.split("\n"):
                        if "🔑" in line or "✅" in line or "❌" in line:
                            get_module_logger(__name__).info(f"  {line.strip()}")
                if not dry_run:
                    import subprocess as sp

                    sp.run(["sync"], check=False, capture_output=True)
                    import time

                    time.sleep(0.5)
                    if not self._reload_env_file():
                        return False
                return True
            get_module_logger(__name__).error(
                f"Secret generation failed: {result.stderr}"
            )
            return False
        except _EnvironmentRollbackError:
            raise
        except subprocess.TimeoutExpired:
            get_module_logger(__name__).error("Secret generation timed out")
            return False
        except Exception as e:
            get_module_logger(__name__).error(f"Error running generator: {e}")
            return False

    def _load_env_file(self) -> bool:
        self._check_env_symlink()
        if not self._ensure_env_file():
            return False
        try:
            self._read_env_file()
            loaded_secrets = [s for s in self.CRITICAL_SECRETS if os.getenv(s)]
            missing_after_load = [s for s in self.CRITICAL_SECRETS if not os.getenv(s)]
            get_module_logger(__name__).info(
                f"Environment variables loaded from .env (PID: {os.getpid()})"
            )
            get_module_logger(__name__).info(
                f"   Critical secrets loaded: {len(loaded_secrets)}/{len(self.CRITICAL_SECRETS)}"
            )
            if missing_after_load:
                get_module_logger(__name__).error(
                    f"❌ CRITICAL SECRETS MISSING AFTER .ENV LOAD: {missing_after_load}"
                )
                get_module_logger(__name__).error(
                    f"   These secrets are REQUIRED but not found in {self.env_path}"
                )
                get_module_logger(__name__).error(
                    "   Check your .env file contains these variables!"
                )
            return True
        except PermissionError as e:
            get_module_logger(__name__).error(
                "PERMISSION ERROR reading .env file (%s)", type(e).__name__
            )
            get_module_logger(__name__).info("Attempting automatic permission fix...")
            success, message = self.fix_env_permissions()
            if success:
                get_module_logger(__name__).info(
                    "✅ Permission issues fixed - retrying .env load"
                )
                try:
                    self._read_env_file()
                    get_module_logger(__name__).info(
                        "✅ Successfully loaded .env after permission fix"
                    )
                    return True
                except Exception as retry_error:
                    get_module_logger(__name__).error(
                        "Still cannot read .env after fix (%s)",
                        type(retry_error).__name__,
                    )
                    raise PermissionError(
                        f"Cannot read config file after permission fix: {self.env_path}\nError type: {type(retry_error).__name__}"
                    ) from None
            else:
                get_module_logger(__name__).error(f"❌ Could not auto-fix:\n{message}")
                raise PermissionError(
                    f"Permission denied for config file: {self.env_path}\nAuto-fix failed with message:\n{message}"
                )
        except _EnvironmentRollbackError:
            raise
        except Exception as e:
            get_module_logger(__name__).error(
                "Failed to load environment (%s)", type(e).__name__
            )
            if IS_PRODUCTION:
                raise RuntimeError(
                    f"Cannot load environment file: {self.env_path} ({type(e).__name__})"
                ) from None
            return False

    def _check_env_symlink(self) -> None:
        if self.env_path.is_symlink():
            try:
                target = self.env_path.resolve()
                get_module_logger(__name__).info(
                    f"Loading .env from symlink: {self.env_path} -> {target}"
                )
                if not target.exists():
                    get_module_logger(__name__).error(
                        f"SYMLINK ERROR: Target does not exist: {target}"
                    )
                    get_module_logger(__name__).error(f"  Symlink: {self.env_path}")
                    get_module_logger(__name__).error(f"  Expected target: {target}")
                    get_module_logger(__name__).error(
                        "  This may indicate a deployment configuration issue"
                    )
                    get_module_logger(__name__).info(
                        "Attempting automatic permission fix..."
                    )
                    success, message = self.fix_env_permissions()
                    if success:
                        get_module_logger(__name__).info(
                            "✅ Permission issues fixed - retrying .env load"
                        )
                        target = self.env_path.resolve()
                        if not target.exists():
                            get_module_logger(__name__).error(
                                "❌ Fix unsuccessful - target still missing"
                            )
                            raise FileNotFoundError(
                                f"Symlink target does not exist: {target}\nExpected config file at: {target}\nRun: sudo cp /etc/gadnet/config.env.example {target}"
                            )
                    else:
                        get_module_logger(__name__).error(
                            f"❌ Could not auto-fix:\n{message}"
                        )
                        raise FileNotFoundError(
                            f"Symlink target missing and auto-fix failed: {target}\nManual fix required:\n{message}"
                        )
                if not os.access(target, os.R_OK):
                    get_module_logger(__name__).error(
                        f"SYMLINK PERMISSION ERROR: Cannot read target: {target}"
                    )
                    get_module_logger(__name__).error(f"  Symlink: {self.env_path}")
                    get_module_logger(__name__).error(
                        f"  Current user: {os.getenv('USER', 'unknown')}"
                    )
                    get_module_logger(__name__).error(
                        f"  Target permissions: {oct(target.stat().st_mode)[-3:]}"
                    )
                    get_module_logger(__name__).error(
                        "  Check that current user has read access to target file"
                    )
                    get_module_logger(__name__).info(
                        "Attempting automatic permission fix..."
                    )
                    success, message = self.fix_env_permissions()
                    if success:
                        get_module_logger(__name__).info(
                            "✅ Permission issues fixed - retrying .env load"
                        )
                        if not os.access(target, os.R_OK):
                            get_module_logger(__name__).error(
                                "❌ Fix unsuccessful - still cannot read file"
                            )
                            raise PermissionError(
                                f"Cannot read config file: {target}\nCurrent user: {os.getenv('USER', 'unknown')}\nFix: sudo chmod 644 {target}"
                            )
                    else:
                        get_module_logger(__name__).error(
                            f"❌ Could not auto-fix:\n{message}"
                        )
                        raise PermissionError(
                            f"Permission denied and auto-fix failed: {target}\nManual fix required:\n{message}"
                        )
                get_module_logger(__name__).debug(
                    "Symlink validation passed - target is readable"
                )
            except Exception as e:
                get_module_logger(__name__).error(
                    f"SYMLINK DIAGNOSTIC ERROR: Failed to validate symlink: {e}"
                )
                get_module_logger(__name__).error(f"  Symlink path: {self.env_path}")

    def _ensure_env_file(self) -> bool:
        if not self.env_path.exists():
            get_module_logger(__name__).warning(
                f".env file not found at: {self.env_path}"
            )
            missing = [s for s in self.CRITICAL_SECRETS if not os.getenv(s)]
            if not IS_PRODUCTION:
                if missing:
                    get_module_logger(__name__).warning(
                        f"No .env file at {self.env_path}; these critical secrets are also absent from the environment: {', '.join(missing)}. Continuing because this is not a production run."
                    )
                else:
                    get_module_logger(__name__).info(
                        "No .env file, but every critical secret is already in the environment - continuing without a file."
                    )
                return False
            if sys.platform != "win32":
                get_module_logger(__name__).info(
                    "Checking if this is a deployment with missing symlink..."
                )
                success, message = self.fix_env_permissions()
                if success and self.env_path.exists():
                    get_module_logger(__name__).info(
                        "✅ .env symlink created - continuing with load"
                    )
                else:
                    get_module_logger(__name__).debug(f"Auto-fix result: {message}")
                    raise FileNotFoundError(
                        f"Config file not found: {self.env_path}\nMissing secrets: {', '.join(missing)}\nFor local dev, export GADNET_DEV_ENV_FILE (see dev/README.md)\nOn the device: sudo cp /etc/gadnet/config.env.example {self.env_path}\nOr generate new: python {self.generator_script}"
                    )
            else:
                raise FileNotFoundError(
                    f"Config file not found: {self.env_path}\nMissing secrets: {', '.join(missing)}\nFor local dev, export GADNET_DEV_ENV_FILE (see dev/README.md)\nExample: cp .env.example {self.env_path}"
                )
        return True

    def _read_env_file(self) -> None:
        updates = self._prepare_env_updates()
        previous: dict[str, str | None] = {}
        try:
            for key, value in updates.items():
                if key not in self.CRITICAL_SECRETS and key in os.environ:
                    continue
                previous[key] = os.environ.get(key)
                if (
                    key in self.CRITICAL_SECRETS
                    and previous[key] is not None
                    and previous[key] != value
                ):
                    get_module_logger(__name__).warning(
                        "Overriding system environment variable %s with .env value (system value may be stale or weak)",
                        key,
                    )
                _set_env_secret(key, value)
        except BaseException:
            _restore_env_values(previous)
            raise

    def _prepare_env_updates(self) -> dict[str, str]:
        updates: dict[str, str] = {}
        with open(self.env_path) as stream:
            for line in stream:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key, value = key.strip(), value.strip()
                if not (value.startswith('"') or value.startswith("'")):
                    if " #" in value:
                        value = value.split(" #")[0].strip()
                    elif "\t#" in value:
                        value = value.split("\t#")[0].strip()
                if (value.startswith('"') and value.endswith('"')) or (
                    value.startswith("'") and value.endswith("'")
                ):
                    value = value[1:-1]
                if not key or "\x00" in key:
                    raise ValueError("Invalid environment variable name in file")
                if key not in self.CRITICAL_SECRETS and (
                    key in os.environ or key in updates
                ):
                    continue
                if not value or "\x00" in value:
                    raise ValueError("Invalid environment variable value in file")
                updates[key] = value
        return updates

    def ensure_secure_environment(self, auto_generate: bool = True) -> bool:
        global _security_init_logged
        if not _security_init_logged:
            get_module_logger(__name__).info("=" * 80)
            get_module_logger(__name__).info(
                "🚀 ENVIRONMENT SECURITY INITIALIZATION - gadnet.pl"
            )
            get_module_logger(__name__).info("=" * 80)
            _security_init_logged = True
        else:
            get_module_logger(__name__).debug("Re-checking environment security...")
        is_ready, validation = self.check_environment_readiness()
        if is_ready:
            get_module_logger(__name__).info("✅ All secrets are secure and ready!")
            return True
        if validation["missing_secrets"]:
            get_module_logger(__name__).warning(
                f"⚠️  Missing secrets: {', '.join(validation['missing_secrets'])}"
            )
        if validation["weak_secrets"]:
            get_module_logger(__name__).warning(
                f"⚠️  Weak secrets: {', '.join(validation['weak_secrets'])}"
            )
        should_generate = (
            auto_generate
            and os.getenv("ZT_AUTO_GENERATE_SECRETS", "true").lower() == "true"
        )
        if IS_PRODUCTION and (not should_generate):
            get_module_logger(__name__).critical(
                "❌ CRITICAL: Production environment with insecure secrets!\n   Run: python scripts/setup/generate-secure-env.py\n   Or set: ZT_AUTO_GENERATE_SECRETS=true"
            )
            return False
        first_boot_marker = Path(FIRST_BOOT_MARKER)
        if first_boot_marker.exists() and should_generate:
            get_module_logger(__name__).critical(
                "❌ CRITICAL: Secrets missing but first-boot already completed!\n   This indicates config file corruption or loading failure.\n   Auto-generation is DISABLED after first-boot for security.\n   Troubleshooting:\n   1. Check config file: ls -la /etc/gadnet/config.env\n   2. Verify secrets exist: grep -E 'ENCRYPTION_KEY|JWT_SECRET' /etc/gadnet/config.env\n   3. Check permissions: stat /etc/gadnet/config.env\n   4. If corrupted, manually restore from backup or re-run first-boot"
            )
            return False
        secrets_generated_marker = Path(_data_subpath(".secrets-generated"))
        if secrets_generated_marker.exists() and should_generate:
            get_module_logger(__name__).info(
                f"🔒 Secrets were already generated by first-boot Stage 1\n   Marker exists: {secrets_generated_marker}\n   Python regeneration disabled - attempting to reload existing secrets"
            )
            get_module_logger(__name__).info(
                "Attempting to reload secrets from file with cleared cache..."
            )
            is_ready, validation = self._reload_and_validate_env()
            if is_ready:
                get_module_logger(__name__).info(
                    "✅ Secrets loaded successfully after cache clear!"
                )
                return True
            get_module_logger(__name__).error(
                "❌ Secret validation failed but secrets were already generated!\n   This indicates a loading problem, not a generation problem.\n   Troubleshooting:\n   1. Check config file: cat /etc/gadnet/config.env | grep API_SECRET_KEY\n   2. Verify symlink: ls -la /opt/gadnet/.env\n   3. Check permissions: stat /etc/gadnet/config.env"
            )
            return False
        if should_generate:
            return self._generate_and_validate_env()
        get_module_logger(__name__).error(
            "❌ Environment not secure. To fix:\n   1. Run: python scripts/setup/generate-secure-env.py\n   2. Or set: ZT_AUTO_GENERATE_SECRETS=true"
        )
        return False

    def _reload_env_file(self) -> bool:
        previous = dict(os.environ)
        try:
            for name in self.CRITICAL_SECRETS:
                os.environ.pop(name, None)
            loaded = self._load_env_file()
        except BaseException:
            _restore_env_snapshot(previous)
            raise
        if loaded is not True:
            _restore_env_snapshot(previous)
            return False
        return True

    def _reload_and_validate_env(self) -> tuple[bool, dict]:
        previous = dict(os.environ)
        try:
            loaded = self._reload_env_file()
            ready, validation = self.check_environment_readiness()
        except BaseException:
            _restore_env_snapshot(previous)
            raise
        if loaded is not True or ready is not True:
            _restore_env_snapshot(previous)
            return False, validation
        return True, validation

    def _generate_and_validate_env(self) -> bool:
        previous = dict(os.environ)
        try:
            get_module_logger(__name__).info("🔄 Auto-generating secure secrets...")
            if self.auto_generate_secrets():
                is_ready, validation = self.check_environment_readiness()
                if is_ready:
                    get_module_logger(__name__).info(
                        "✅ Secure secrets generated successfully!"
                    )
                    return True
                get_module_logger(__name__).info(
                    "⏳ Retrying validation after filesystem sync delay..."
                )
                import time

                time.sleep(1.0)
                is_ready, validation = self._reload_and_validate_env()
                if is_ready:
                    get_module_logger(__name__).info(
                        "✅ Secure secrets verified after retry!"
                    )
                    return True
                get_module_logger(__name__).error(
                    "❌ Secret generation completed but validation still fails after retry"
                )
                get_module_logger(__name__).error(
                    f"   Missing: {validation.get('missing_secrets', [])}"
                )
                get_module_logger(__name__).error(
                    f"   Weak: {validation.get('weak_secrets', [])}"
                )
            else:
                get_module_logger(__name__).error("❌ Failed to auto-generate secrets")
        except BaseException:
            _restore_env_snapshot(previous)
            raise
        _restore_env_snapshot(previous)
        return False

    def get_security_summary(self) -> dict:
        is_ready, validation = self.check_environment_readiness()

        total_secrets = len(self.CRITICAL_SECRETS)
        secure_secrets = sum(
            1
            for k, v in validation["validation_details"].items()
            if v.get("valid", False)
        )

        avg_entropy = 0.0
        entropy_values = [
            v.get("entropy", 0)
            for v in validation["validation_details"].values()
            if v.get("entropy", 0) > 0
        ]
        if entropy_values:
            avg_entropy = sum(entropy_values) / len(entropy_values)

        return {
            "secure": is_ready,
            "total_secrets": total_secrets,
            "secure_secrets": secure_secrets,
            "missing_secrets": len(validation["missing_secrets"]),
            "weak_secrets": len(validation["weak_secrets"]),
            "average_entropy": round(avg_entropy, 2),
            "meets_owasp_2024": is_ready and avg_entropy >= 4.0,
            "validation_details": validation["validation_details"],
            "recommendations": validation["recommendations"],
        }


env_initializer = EnvironmentInitializer()


def initialize_secure_environment() -> bool:
    return env_initializer.ensure_secure_environment(auto_generate=True)
