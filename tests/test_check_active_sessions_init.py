import os

_SCRIPT = os.path.join(
    os.path.dirname(__file__),
    "..",
    "router",
    "scripts",
    "maintenance",
    "runtime",
    "check_active_sessions.py",
)


def _source() -> str:
    with open(_SCRIPT, encoding="utf-8") as fh:
        return fh.read()


def test_init_db_does_not_use_never_none_proxy_guard():
    src = _source()
    assert "database.db is None" not in src, (
        "check_active_sessions.py reintroduced the broken `database.db is None` "
        "guard; the proxy is never None by identity. Use "
        "database.is_db_initialized() + database.set_db() instead."
    )


def test_init_db_installs_instance_via_set_db():
    src = _source()
    assert "database.set_db(database.get_db())" in src
    assert "database.is_db_initialized()" in src


def test_init_db_does_not_await_synchronous_get_db():
    assert "await database.get_db()" not in _source()


def test_init_db_reaches_config_ready_phase():
    src = _source()
    assert "StartupPhase.CONFIG_INITIALIZING" in src
    assert "StartupPhase.CONFIG_READY" in src


def test_downgrades_api_logger_to_quiet_bootstrap_spam():
    src = _source()
    assert 'logging.getLogger("api").setLevel(logging.WARNING)' in src, (
        "check_active_sessions.py must downgrade the api.* loggers to WARNING to "
        "keep the per-minute cron from flooding session-checker.log with INFO "
        "bootstrap banners."
    )


def test_workers_do_not_mask_fatal_errors():
    src = _source()
    assert (
        'logger.error(f"Fatal error in session checker: {e}", exc_info=True)\n        raise'
        in src
    )
    assert 'logger.error(f"Error in cleanup: {e}", exc_info=True)\n        raise' in src
