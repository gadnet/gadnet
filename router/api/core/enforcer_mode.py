from api.core.config import _get_system_value

ENFORCER_MODE_IN_PROCESS = "in_process"
ENFORCER_MODE_SEPARATE = "separate_process"
_VALID_MODES = frozenset({ENFORCER_MODE_IN_PROCESS, ENFORCER_MODE_SEPARATE})


def get_enforcer_mode() -> str:
    mode = _get_system_value("GADNET_ENFORCER_MODE", ENFORCER_MODE_IN_PROCESS, str)
    return mode if mode in _VALID_MODES else ENFORCER_MODE_IN_PROCESS


def is_separate_enforcer_mode() -> bool:
    return get_enforcer_mode() == ENFORCER_MODE_SEPARATE


def enforcement_runs_in_web() -> bool:
    return not is_separate_enforcer_mode()
