#!/usr/bin/env python3

import logging
import os
import sys
from pathlib import Path

import pytest

if sys.platform == "win32" and "_pytest" not in sys.modules:
    import io

    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

logging.basicConfig(
    level=logging.DEBUG, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)


@pytest.mark.integration
def test_startup_sequence(monkeypatch, tmp_path):
    import importlib
    import secrets as _secrets

    _env_mod = importlib.import_module(
        "api.infrastructure.configuration.env_initializer"
    )

    monkeypatch.setenv(
        "REDIS_PASSWORD", os.environ.get("REDIS_PASSWORD") or _secrets.token_urlsafe(48)
    )
    complete_env = tmp_path / "complete.env"
    complete_env.write_text(
        "".join(
            f"{name}={os.environ.get(name) or _secrets.token_urlsafe(48)}\n"
            for name in _env_mod.EnvironmentInitializer.CRITICAL_SECRETS
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(_env_mod.env_initializer, "env_path", complete_env)

    from api.core.config import _resolve_env_file

    resolved = Path(_resolve_env_file())
    env_path = (
        resolved if resolved.is_absolute() else Path(__file__).parents[2] / resolved
    )
    assert env_path.exists(), f".env file NOT found at: {env_path}"

    try:
        from api.core.startup_state import StartupPhase, get_phase, set_phase

        set_phase(StartupPhase.ENV_LOADING)

        from api.infrastructure.configuration.env_initializer import (
            initialize_secure_environment,
        )

        init_result = initialize_secure_environment()
        assert init_result, "Environment initialization failed"

        set_phase(StartupPhase.ENV_LOADED)
    except AssertionError:
        raise
    except Exception as e:
        pytest.fail(f"Exception during environment init: {e}")

    critical_secrets = [
        "JWT_SECRET_KEY",
        "ENCRYPTION_KEY",
        "ZT_FILE_ENCRYPTION_KEY",
        "ZT_FILE_STORAGE_SALT",
        "ZT_BACKUP_ENCRYPTION_KEY",
        "API_SECRET_KEY",
    ]

    missing_secrets = []
    for secret in critical_secrets:
        value = os.getenv(secret)
        if not value:
            missing_secrets.append(secret)

    assert (
        not missing_secrets
    ), f"Missing {len(missing_secrets)} critical secrets: {missing_secrets}"

    try:
        current_phase = get_phase()
        assert (
            current_phase.value >= StartupPhase.ENV_LOADED.value
        ), f"Environment NOT loaded (phase: {current_phase.name})"
    except AssertionError:
        raise
    except Exception as e:
        pytest.fail(f"Error checking phases: {e}")

    try:
        from api.core.config import get_config

        config = get_config()
        assert config is not None, "get_config() returned None"

        if hasattr(config, "security") and hasattr(config.security, "JWT_SECRET_KEY"):
            assert config.security.JWT_SECRET_KEY, "JWT_SECRET_KEY is empty!"

    except AssertionError:
        raise
    except Exception as e:
        pytest.fail(f"Failed to get config: {e}")

    emergency_log = "/tmp/gadnet-startup.log"
    if os.path.exists(emergency_log):
        with open(emergency_log) as f:
            lines = f.readlines()

        recent_lines = lines[-50:] if len(lines) > 50 else lines
        pids = set()
        for line in recent_lines:
            if "[PID:" in line:
                try:
                    pid_str = line.split("[PID:")[1].split("]")[0]
                    pids.add(pid_str)
                except Exception:
                    pass
