from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from api.infrastructure.setup import pin_manager as pm


def test_pin_is_not_written_to_syslog_and_the_file_lives_in_the_run_dir(
    tmp_path: Path,
) -> None:
    fake_syslog = MagicMock()
    mgr = pm.SetupPINManager.__new__(pm.SetupPINManager)

    with (
        patch.object(pm, "syslog", fake_syslog),
        patch(
            "api.core.config._get_system_value",
            lambda key, default=None, *a, **k: (
                str(tmp_path) if key == "GADNET_RUN_DIR" else default
            ),
        ),
    ):
        mgr._display_pin_header("978049")

    logged = " ".join(
        arg
        for c in fake_syslog.syslog.call_args_list
        for arg in (*c.args, *c.kwargs.values())
        if isinstance(arg, str)
    )
    assert "SETUP-PIN" in logged
    assert "978" not in logged and "049" not in logged
    assert "978 049" in (tmp_path / "setup-pin-display.log").read_text("utf-8")
