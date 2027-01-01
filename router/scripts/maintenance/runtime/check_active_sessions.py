#!/usr/bin/env python3

import asyncio
import logging
import sys
from pathlib import Path

_script = Path(__file__).resolve()
sys.path.insert(
    0,
    str(_script.parents[4] if _script.parent.name == "runtime" else _script.parents[2]),
)

from api.core.startup_state import StartupPhase, set_phase  # noqa: E402

if __name__ == "__main__":
    logging.getLogger("api").setLevel(logging.WARNING)
    logging.getLogger("api.core.config").setLevel(logging.ERROR)

    from api.infrastructure.configuration.env_initializer import (  # noqa: E402
        initialize_secure_environment,
    )

    set_phase(StartupPhase.ENV_LOADING)
    if not initialize_secure_environment():
        print(
            "ERROR: check_active_sessions: failed to initialize secure environment "
            "(is /etc/gadnet/config.env readable by the cron user?)",
            file=sys.stderr,
        )
        sys.exit(1)
    set_phase(StartupPhase.ENV_LOADED)

from api.core import database  # noqa: E402
from api.core.database_keys import DatabaseKeys  # noqa: E402
from api.infrastructure.logging.logger_factory import get_logger  # noqa: E402


async def init_db():
    if database.is_db_initialized():
        return database.db
    from api.core.config import get_config

    set_phase(StartupPhase.CONFIG_INITIALIZING)
    get_config()
    set_phase(StartupPhase.CONFIG_READY)
    database.set_db(database.get_db())
    return database.db


logger = get_logger(__name__)


async def check_session_schedule_compliance():
    try:
        active_session_macs = await database.db.smembers(
            DatabaseKeys.ACTIVE_SESSIONS_INDEX
        )

        if not active_session_macs:
            logger.debug("No active sessions to check")
            return True

        from api.auth.models import ActiveUserSession
        from api.auth.user_context import user_context_authenticator
        from api.scheduling.schedule_validator import ScheduleValidator

        logger.info(f"Checking {len(active_session_macs)} active session(s)")

        checked_count = 0
        terminated_count = 0
        errors_count = 0

        for device_mac in active_session_macs:
            try:
                session_data = await database.db.get(
                    DatabaseKeys.active_user_session_key(device_mac)
                )

                if not session_data:
                    logger.warning(
                        f"Session data not found for {device_mac} - removing from active set"
                    )
                    await database.db.srem(
                        DatabaseKeys.ACTIVE_SESSIONS_INDEX, device_mac
                    )
                    continue

                session = ActiveUserSession(**session_data)
                checked_count += 1

                if session.is_expired:
                    logger.info(
                        f"Session {session.session_id} expired (timeout) - terminating"
                    )
                    await user_context_authenticator.terminate_session(
                        session, "Session timeout"
                    )
                    terminated_count += 1
                    continue

                if session.heartbeat_expired:
                    logger.info(
                        f"Session {session.session_id} heartbeat expired - terminating"
                    )
                    await user_context_authenticator.terminate_session(
                        session, "Heartbeat timeout - no communication from client"
                    )
                    terminated_count += 1
                    continue

                policy = await user_context_authenticator._get_user_session_policy(
                    session.username, session.device_mac
                )

                if not policy:
                    logger.warning(
                        f"Policy not found for session {session.session_id} - terminating"
                    )
                    await user_context_authenticator.terminate_session(
                        session, "Policy not found"
                    )
                    terminated_count += 1
                    continue

                if policy.session_mode == "per_user_with_schedule":
                    access_allowed, reason = ScheduleValidator.is_access_allowed(
                        policy.schedule, policy.calendar_restrictions
                    )

                    if not access_allowed:
                        logger.info(
                            f"Session {session.session_id} outside schedule: {reason} - terminating"
                        )
                        await user_context_authenticator.terminate_session(
                            session, f"Access window ended: {reason}"
                        )

                        await user_context_authenticator._handle_unauthorized_access(
                            session.device_mac, policy.unauthorized_action
                        )

                        terminated_count += 1
                        continue

                logger.debug(
                    f"Session {session.session_id} OK - {session.username}@{session.device_mac}"
                )

            except Exception as e:
                logger.error(
                    f"Error checking session for {device_mac}: {e}", exc_info=True
                )
                errors_count += 1

        logger.info(
            f"Session check complete: {checked_count} checked, "
            f"{terminated_count} terminated, {errors_count} errors"
        )
        return errors_count == 0

    except Exception as e:
        logger.error(f"Fatal error in session checker: {e}", exc_info=True)
        raise


async def cleanup_stale_data():
    try:
        session_keys = await database.db.keys(
            f"{DatabaseKeys.ACTIVE_USER_SESSION_PREFIX}*"
        )
        if not session_keys:
            return True
        from api.auth.models import ActiveUserSession

        cleaned = 0
        errors_count = 0

        for key in session_keys:
            session_data = await database.db.get(key)

            if session_data:
                try:
                    session = ActiveUserSession(**session_data)

                    if not session.is_active:
                        device_mac = session.device_mac

                        await database.db.srem(
                            DatabaseKeys.ACTIVE_SESSIONS_INDEX, device_mac
                        )

                        await database.db.expire(key, 86400)

                        logger.debug(
                            f"Cleaned up inactive session: {session.session_id}"
                        )
                        cleaned += 1

                except Exception as e:
                    logger.warning(f"Error processing session {key}: {e}")
                    errors_count += 1

        if cleaned > 0:
            logger.info(f"Cleaned up {cleaned} stale session(s)")
        return errors_count == 0

    except Exception as e:
        logger.error(f"Error in cleanup: {e}", exc_info=True)
        raise


async def main():
    try:
        await init_db()
        if await check_session_schedule_compliance() is False:
            raise RuntimeError("Session compliance check was incomplete")

        if await cleanup_stale_data() is False:
            raise RuntimeError("Stale session cleanup was incomplete")

        logger.debug("Session check completed successfully")
        sys.exit(0)

    except Exception as e:
        logger.critical(f"CRITICAL: Session checker failed: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Session checker interrupted by user")
        sys.exit(130)
    except Exception as e:
        logger.critical(f"Unexpected error: {e}", exc_info=True)
        sys.exit(1)
